use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use mongodb::bson::{DateTime as BsonDateTime, oid::ObjectId};
use tracing::{info, warn};

use crate::{
    common::{
        errors::AppError,
        validation::{normalize_email, validate_password_strength},
    },
    config::settings::BootstrapSettings,
    repository::{
        permission::{dao::permission::Permission, permission_repository::PermissionRepository},
        role::{dao::role::Role, role_repository::RoleRepository},
        user::{
            dao::user::{AccountStatus, User, UserProfileInfo},
            user_repository::UserRepository,
        },
    },
    security::password::hash_password,
};

pub const ROLE_SUPER_ADMIN: &str = "Super Administrator";
pub const ROLE_ADMIN: &str = "Administrator";
pub const ROLE_MODERATOR: &str = "Moderator";
pub const ROLE_USER: &str = "User";

pub const SYSTEM_PERMISSIONS: &[(&str, &str, &str)] = &[
    (
        "users",
        "read",
        "View user accounts, roles, and effective permissions",
    ),
    ("users", "create", "Create new user accounts"),
    ("users", "update", "Update user accounts and account status"),
    ("users", "delete", "Delete user accounts"),
    (
        "users",
        "assign_roles",
        "Assign or remove roles for user accounts",
    ),
    (
        "users",
        "manage_self_roles",
        "Modify one's own assigned roles (restricted capability)",
    ),
    ("roles", "read", "View roles and their assigned permissions"),
    ("roles", "create", "Create custom roles"),
    (
        "roles",
        "update",
        "Update roles and manage role permissions",
    ),
    ("roles", "delete", "Delete non-system roles"),
    ("permissions", "read", "View available permissions"),
    ("permissions", "create", "Create custom permissions"),
    ("permissions", "update", "Update non-system permissions"),
    ("permissions", "delete", "Delete non-system permissions"),
    ("profile", "read", "View own user profile"),
    ("profile", "update", "Update own user profile and password"),
    ("profile", "delete", "Delete own user account"),
    (
        "audit_logs",
        "read",
        "View system audit logs and activity history",
    ),
    (
        "organisations",
        "read",
        "View organisations and their memberships",
    ),
    ("organisations", "create", "Create new organisations"),
    ("organisations", "update", "Update organisation details"),
    ("organisations", "delete", "Delete organisations"),
    (
        "organisations",
        "manage_members",
        "Add, update status, or remove organisation members",
    ),
];

pub async fn seed_system_rbac(
    permission_repo: &Arc<dyn PermissionRepository>,
    role_repo: &Arc<dyn RoleRepository>,
    user_repo: &Arc<dyn UserRepository>,
    bootstrap: &BootstrapSettings,
) -> Result<(), AppError> {
    let now = BsonDateTime::now();
    let mut perm_map: HashMap<String, ObjectId> = HashMap::new();
    let mut newly_created_perms: HashSet<ObjectId> = HashSet::new();

    for &(resource, action, description) in SYSTEM_PERMISSIONS {
        let name = format!("{resource}.{action}");
        if let Some(existing) = permission_repo.find_by_name(&name).await? {
            perm_map.insert(name, existing.id);
        } else {
            let perm = Permission {
                id: ObjectId::new(),
                name: name.clone(),
                description: description.to_string(),
                resource: resource.to_string(),
                action: action.to_string(),
                is_system: true,
                version: 0,
                created_at: now,
                updated_at: now,
            };
            match permission_repo.create(&perm).await {
                Ok(created) => {
                    newly_created_perms.insert(created.id);
                    perm_map.insert(name, created.id);
                }
                Err(AppError::Conflict { .. }) => {
                    // Concurrent multi-replica startup race: re-fetch the winning record.
                    let existing = permission_repo.find_by_name(&name).await?.ok_or_else(|| {
                        AppError::internal(format!(
                            "Permission '{name}' missing after duplicate-key conflict"
                        ))
                    })?;
                    // Treat raced system permissions as newly seeded so all replicas reconcile them.
                    newly_created_perms.insert(existing.id);
                    perm_map.insert(name, existing.id);
                }
                Err(err) => return Err(err),
            }
        }
    }

    let all_perm_ids: Vec<ObjectId> = perm_map.values().copied().collect();
    let collect_perms = |names: &[&str]| -> Vec<ObjectId> {
        names
            .iter()
            .filter_map(|n| perm_map.get(*n).copied())
            .collect()
    };

    let admin_perms = collect_perms(&[
        "users.read",
        "users.create",
        "users.update",
        "users.delete",
        "users.assign_roles",
        "roles.read",
        "roles.create",
        "roles.update",
        "roles.delete",
        "permissions.read",
        "audit_logs.read",
        "organisations.read",
        "organisations.create",
        "organisations.update",
        "organisations.delete",
        "organisations.manage_members",
        "profile.read",
        "profile.update",
        "profile.delete",
    ]);

    let moderator_perms = collect_perms(&[
        "users.read",
        "users.update",
        "roles.read",
        "permissions.read",
        "organisations.read",
        "profile.read",
        "profile.update",
        "profile.delete",
    ]);

    let user_perms = collect_perms(&["profile.read", "profile.update", "profile.delete"]);

    let role_defs = [
        (
            ROLE_SUPER_ADMIN,
            "Full unrestricted administrative access across the entire platform",
            all_perm_ids,
        ),
        (
            ROLE_ADMIN,
            "Administrative management of users and roles",
            admin_perms,
        ),
        (
            ROLE_MODERATOR,
            "Read access to users, roles, and permissions with limited account moderation",
            moderator_perms,
        ),
        (
            ROLE_USER,
            "Standard authenticated user with self-service profile access",
            user_perms,
        ),
    ];

    let mut super_admin_role_id: Option<ObjectId> = None;

    for (name, description, permissions) in role_defs {
        let role_id = if let Some(existing) = role_repo.find_by_name(name).await? {
            // Super Administrator must always retain every system permission (even across
            // interrupted multi-replica upgrades). Other system roles only receive newly added
            // permissions so intentional admin customizations are preserved.
            let missing_perms: Vec<ObjectId> = permissions
                .iter()
                .copied()
                .filter(|perm_id| {
                    !existing.permissions.contains(perm_id)
                        && (name == ROLE_SUPER_ADMIN || newly_created_perms.contains(perm_id))
                })
                .collect();
            if !missing_perms.is_empty() {
                role_repo
                    .add_permissions(existing.id, &missing_perms, now)
                    .await?;
            }
            existing.id
        } else {
            let role = Role {
                id: ObjectId::new(),
                name: name.to_string(),
                description: description.to_string(),
                permissions,
                is_system: true,
                version: 0,
                created_at: now,
                updated_at: now,
            };
            match role_repo.create(&role).await {
                Ok(created) => created.id,
                Err(AppError::Conflict { .. }) => role_repo
                    .find_by_name(name)
                    .await?
                    .map(|r| r.id)
                    .ok_or_else(|| {
                        AppError::internal(format!("Role '{name}' missing after conflict"))
                    })?,
                Err(err) => return Err(err),
            }
        };

        if name == ROLE_SUPER_ADMIN {
            super_admin_role_id = Some(role_id);
        }
    }

    // Optional bootstrap Super Administrator creation if password is provided and no active super admin exists.
    if let Some(sa_role_id) = super_admin_role_id
        && !bootstrap.super_admin_password.trim().is_empty()
        && !bootstrap.super_admin_email.trim().is_empty()
    {
        let existing_super_admins = user_repo.count_active_users_with_role(sa_role_id).await?;
        if existing_super_admins == 0 {
            let email = normalize_email(&bootstrap.super_admin_email);
            if !validator::ValidateEmail::validate_email(&email) {
                return Err(AppError::Internal(format!(
                    "BOOTSTRAP_SUPER_ADMIN_EMAIL '{}' is not a valid email address",
                    bootstrap.super_admin_email
                )));
            }
            if user_repo.find_by_email(&email).await?.is_none() {
                if let Err(err) = validate_password_strength(&bootstrap.super_admin_password) {
                    return Err(AppError::Internal(format!(
                        "BOOTSTRAP_SUPER_ADMIN_PASSWORD does not meet password strength requirements: {}",
                        err.message.as_deref().unwrap_or("password is too weak")
                    )));
                }
                let password_hash = hash_password(bootstrap.super_admin_password.clone()).await?;
                let admin_user = User {
                    id: ObjectId::new(),
                    first_name: bootstrap.super_admin_first_name.clone(),
                    last_name: bootstrap.super_admin_last_name.clone(),
                    email: email.clone(),
                    password_hash,
                    status: AccountStatus::Active,
                    email_verified: true,
                    roles: vec![sa_role_id],
                    token_version: 1,
                    failed_login_attempts: 0,
                    locked_until: None,
                    profile: UserProfileInfo::default(),
                    created_at: now,
                    updated_at: now,
                    last_login_at: None,
                };
                match user_repo.create(&admin_user).await {
                    Ok(_) => {
                        info!(email = %email, "Bootstrapped initial Super Administrator account");
                    }
                    Err(AppError::Conflict { .. }) => {
                        info!(email = %email, "Initial Super Administrator account already bootstrapped by another replica");
                    }
                    Err(err) => return Err(err),
                }
            } else {
                warn!(
                    email = %email,
                    "No active Super Administrator exists, but BOOTSTRAP_SUPER_ADMIN_EMAIL already belongs to an existing account; skipping bootstrap"
                );
            }
        }
    }

    Ok(())
}
