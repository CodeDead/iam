use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use mongodb::bson::{DateTime as BsonDateTime, oid::ObjectId};
use serde_json::json;
use tracing::warn;

use crate::{
    common::{
        errors::AppError,
        pagination::{PaginatedResponse, PaginationParams},
        validation::{normalize_email, parse_object_id, validate_dto},
    },
    database::{
        mongodb::DistributedMutex,
        seed::{ROLE_SUPER_ADMIN, ROLE_USER},
    },
    middleware::{AuthenticatedUser, PermissionCache},
    repository::{
        auth::refresh_token_repository::RefreshTokenRepository,
        organisation::organisation_repository::OrganisationRepository,
        permission::permission_repository::PermissionRepository,
        role::{dao::role::Role, role_repository::RoleRepository},
        user::{
            dao::user::{AccountStatus, User, UserProfileInfo},
            user_repository::{UserFilter, UserRepository},
        },
    },
    security::password::hash_password,
    services::{
        audit::{AuditEvent, AuditService},
        organisations::{
            build_user_organisation_summary, finalize_user_memberships_on_account_delete,
            validate_user_memberships_for_account_delete,
        },
    },
    web::dto::{
        organisations::UserOrganisationSummary,
        permissions::PermissionResponse,
        roles::RoleSummary,
        users::{
            CreateUserRequest, ListUsersQuery, UpdateUserRequest, UpdateUserRolesRequest,
            UpdateUserStatusRequest, UserResponse,
        },
    },
};

#[derive(Clone)]
pub struct UserService {
    user_repo: Arc<dyn UserRepository>,
    role_repo: Arc<dyn RoleRepository>,
    permission_repo: Arc<dyn PermissionRepository>,
    refresh_token_repo: Arc<dyn RefreshTokenRepository>,
    organisation_repo: Arc<dyn OrganisationRepository>,
    permission_cache: PermissionCache,
    audit_service: AuditService,
    require_email_verification: bool,
    super_admin_lock: DistributedMutex,
    org_owner_delete_lock: DistributedMutex,
}

impl UserService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        role_repo: Arc<dyn RoleRepository>,
        permission_repo: Arc<dyn PermissionRepository>,
        refresh_token_repo: Arc<dyn RefreshTokenRepository>,
        organisation_repo: Arc<dyn OrganisationRepository>,
        permission_cache: PermissionCache,
        audit_service: AuditService,
        require_email_verification: bool,
    ) -> Self {
        Self {
            user_repo,
            role_repo,
            permission_repo,
            refresh_token_repo,
            organisation_repo,
            permission_cache,
            audit_service,
            require_email_verification,
            super_admin_lock: DistributedMutex::in_process("super_admin_mutation"),
            org_owner_delete_lock: DistributedMutex::in_process("org_owner_account_delete"),
        }
    }

    pub fn with_super_admin_lock(mut self, lock: DistributedMutex) -> Self {
        self.super_admin_lock = lock;
        self
    }

    pub fn with_org_owner_delete_lock(mut self, lock: DistributedMutex) -> Self {
        self.org_owner_delete_lock = lock;
        self
    }

    pub async fn list(
        &self,
        actor: &AuthenticatedUser,
        query: ListUsersQuery,
    ) -> Result<PaginatedResponse<UserResponse>, AppError> {
        actor.require_permission("users.read")?;

        let pagination = PaginationParams {
            page: query.page,
            page_size: query.page_size,
            sort_by: query.sort_by,
            sort_order: query.sort_order,
        };

        let filter = UserFilter {
            search: query.search,
            status: query.status,
            skip: pagination.skip(),
            limit: pagination.normalized_page_size(),
            sort_by: pagination
                .sort_by
                .clone()
                .unwrap_or_else(|| "created_at".to_string()),
            sort_order: Some(pagination.sort_order_or_default()),
        };

        let (users, total) = self.user_repo.find_all(&filter).await?;
        let role_ids: HashSet<ObjectId> =
            users.iter().flat_map(|u| u.roles.iter().copied()).collect();
        let role_id_vec: Vec<ObjectId> = role_ids.into_iter().collect();
        let all_roles = self.role_repo.find_by_ids(&role_id_vec).await?;
        let role_map: HashMap<ObjectId, &Role> = all_roles.iter().map(|r| (r.id, r)).collect();

        let mut items = Vec::with_capacity(users.len());
        for user in users {
            let summaries: Vec<RoleSummary> = user
                .roles
                .iter()
                .filter_map(|rid| role_map.get(rid).map(|r| RoleSummary::from(*r)))
                .collect();
            items.push(UserResponse::from_user(user, summaries, None));
        }

        Ok(PaginatedResponse::new(
            items,
            total,
            pagination.normalized_page(),
            pagination.normalized_page_size(),
        ))
    }

    pub async fn get_by_id(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
    ) -> Result<UserResponse, AppError> {
        actor.require_permission("users.read")?;
        let user_id = parse_object_id(id)?;
        let user = self.find_user_or_not_found(user_id).await?;
        self.build_user_response_with_permissions(user).await
    }

    pub async fn create(
        &self,
        actor: &AuthenticatedUser,
        req: CreateUserRequest,
    ) -> Result<UserResponse, AppError> {
        actor.require_permission("users.create")?;
        validate_dto(&req)?;
        if let Some(ref profile) = req.profile {
            validate_dto(profile)?;
        }

        let email = normalize_email(&req.email);
        if self.user_repo.find_by_email(&email).await?.is_some() {
            return Err(AppError::conflict(
                "EMAIL_ALREADY_EXISTS",
                "A user with this email address already exists",
            ));
        }

        // Pre-validate roles before expensive Argon2id hashing to fail fast on invalid requests.
        if req.role_ids.is_empty() {
            let default_role = self
                .role_repo
                .find_by_name(ROLE_USER)
                .await?
                .ok_or_else(|| AppError::internal("Default 'User' role not found"))?;
            self.ensure_actor_can_assign_roles(actor, std::slice::from_ref(&default_role))
                .await?;
        } else {
            actor.require_permission("users.assign_roles")?;
            let roles = self.resolve_and_validate_roles(&req.role_ids).await?;
            self.ensure_actor_can_assign_roles(actor, &roles).await?;
        }

        let password_hash = hash_password(req.password).await?;

        // Re-fetch the actor and re-validate role existence and privilege bounds after Argon2id
        // completes so concurrent demotions/disables or role edits during hashing cannot escalate.
        let fresh_actor_access = self.resolve_fresh_actor_access(actor).await?;
        if !fresh_actor_access.permissions.contains("users.create") {
            return Err(AppError::forbidden(
                "INSUFFICIENT_PERMISSIONS",
                "You do not have permission to perform this operation",
            ));
        }
        let assigned_roles = if req.role_ids.is_empty() {
            let default_role = self
                .role_repo
                .find_by_name(ROLE_USER)
                .await?
                .ok_or_else(|| AppError::internal("Default 'User' role not found"))?;
            self.ensure_access_can_assign_roles(
                &fresh_actor_access,
                std::slice::from_ref(&default_role),
            )
            .await?;
            vec![default_role]
        } else {
            if !fresh_actor_access
                .permissions
                .contains("users.assign_roles")
            {
                return Err(AppError::forbidden(
                    "INSUFFICIENT_PERMISSIONS",
                    "You do not have permission to perform this operation",
                ));
            }
            let roles = self.resolve_and_validate_roles(&req.role_ids).await?;
            self.ensure_access_can_assign_roles(&fresh_actor_access, &roles)
                .await?;
            roles
        };
        let now = BsonDateTime::now();
        let email_verified = req.email_verified.unwrap_or(false);
        let default_status = if self.require_email_verification && !email_verified {
            AccountStatus::PendingVerification
        } else {
            AccountStatus::Active
        };
        let status = req.status.unwrap_or(default_status);

        let user = User {
            id: ObjectId::new(),
            first_name: req.first_name.trim().to_string(),
            last_name: req.last_name.trim().to_string(),
            email,
            password_hash,
            status,
            email_verified,
            roles: assigned_roles.iter().map(|r| r.id).collect(),
            token_version: 1,
            failed_login_attempts: 0,
            locked_until: None,
            profile: req.profile.map(UserProfileInfo::from).unwrap_or_default(),
            created_at: now,
            updated_at: now,
            last_login_at: None,
        };

        let created = self.user_repo.create(&user).await?;
        let role_names: Vec<String> = assigned_roles.iter().map(|r| r.name.clone()).collect();
        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "user.created",
                    "user",
                    format!("Created user '{}'", created.email),
                )
                .with_resource(created.id.to_hex(), created.email.clone())
                .with_details(json!({
                    "status": created.status.as_str(),
                    "roles": role_names,
                })),
            )
            .await;
        self.build_user_response_with_permissions(created).await
    }

    pub async fn update(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
        req: UpdateUserRequest,
    ) -> Result<UserResponse, AppError> {
        actor.require_permission("users.update")?;
        validate_dto(&req)?;
        if let Some(ref profile) = req.profile {
            validate_dto(profile)?;
        }

        let user_id = parse_object_id(id)?;
        let user = self.find_user_or_not_found(user_id).await?;
        let actor_access = self.resolve_fresh_actor_access(actor).await?;

        if !actor_access.is_super_admin && self.user_has_super_admin_role(&user).await? {
            return Err(AppError::forbidden(
                "PRIVILEGE_ESCALATION_DENIED",
                "Only a Super Administrator can modify a Super Administrator account",
            ));
        }
        self.ensure_actor_can_manage_target(actor, &user).await?;

        let previous_email = user.email.clone();
        let next_first_name = req.first_name.map(|s| s.trim().to_string());
        let next_last_name = req.last_name.map(|s| s.trim().to_string());
        let next_email = if let Some(email) = req.email {
            let normalized = normalize_email(&email);
            if normalized != user.email {
                if actor.user_id == user_id && !actor_access.is_super_admin {
                    return Err(AppError::forbidden(
                        "SELF_EMAIL_CHANGE_FORBIDDEN",
                        "Use the profile endpoint with current password confirmation to change your own email address",
                    ));
                }
                if self.user_repo.find_by_email(&normalized).await?.is_some() {
                    return Err(AppError::conflict(
                        "EMAIL_ALREADY_EXISTS",
                        "A user with this email address already exists",
                    ));
                }
                Some(normalized)
            } else {
                None
            }
        } else {
            None
        };
        let email_changed = next_email.is_some();

        if actor.user_id == user_id
            && !actor_access.is_super_admin
            && req.email_verified == Some(true)
            && (!user.email_verified || email_changed)
        {
            return Err(AppError::forbidden(
                "SELF_EMAIL_VERIFICATION_FORBIDDEN",
                "Users cannot mark their own email address as verified",
            ));
        }

        let next_email_verified = if email_changed {
            // Reset verification when an admin changes a user's email unless explicitly re-verified.
            Some(req.email_verified.unwrap_or(false))
        } else {
            req.email_verified
        };
        let unverified_transition = self.require_email_verification
            && next_email_verified == Some(false)
            && (email_changed || user.email_verified);
        let transition_to_pending = unverified_transition && user.status == AccountStatus::Active;
        let revoke_sessions = email_changed || transition_to_pending;
        let profile_updated = req.profile.is_some();
        let next_profile = req.profile.map(|p| p.into_patch());

        let update_result = if transition_to_pending {
            let guard = self.super_admin_lock.acquire().await?;
            let guarded_result = async {
                let fresh_user = self.find_user_or_not_found(user_id).await?;
                self.ensure_actor_can_manage_target(actor, &fresh_user)
                    .await?;
                // Recompute pending transition from fresh status so concurrent disables/suspensions
                // are never overwritten back to PendingVerification.
                let fresh_next_status = (fresh_user.status == AccountStatus::Active)
                    .then_some(AccountStatus::PendingVerification);
                if fresh_next_status.is_some()
                    && self.user_has_super_admin_role(&fresh_user).await?
                {
                    self.ensure_not_last_active_super_admin().await?;
                }
                self.user_repo
                    .update_admin_fields(
                        user_id,
                        next_first_name,
                        next_last_name,
                        next_email,
                        next_email_verified,
                        fresh_next_status,
                        revoke_sessions,
                        next_profile,
                        BsonDateTime::now(),
                    )
                    .await
            }
            .await;
            guard.release().await;
            guarded_result
        } else {
            self.user_repo
                .update_admin_fields(
                    user_id,
                    next_first_name,
                    next_last_name,
                    next_email,
                    next_email_verified,
                    None,
                    revoke_sessions,
                    next_profile,
                    BsonDateTime::now(),
                )
                .await
        };
        let updated = update_result?
            .ok_or_else(|| AppError::not_found("USER_NOT_FOUND", "User not found"))?;
        if revoke_sessions {
            if let Err(err) = self
                .refresh_token_repo
                .revoke_all_for_user(updated.id)
                .await
            {
                warn!(
                    user_id = %updated.id,
                    error = %err,
                    "Best-effort refresh token revocation failed after admin user update"
                );
            }
            self.permission_cache.invalidate_user(updated.id).await;
        }
        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "user.updated",
                    "user",
                    format!("Updated user '{}'", updated.email),
                )
                .with_resource(updated.id.to_hex(), updated.email.clone())
                .with_details(json!({
                    "previous_email": previous_email,
                    "email": updated.email,
                    "first_name": updated.first_name,
                    "last_name": updated.last_name,
                    "email_verified": updated.email_verified,
                    "status": updated.status.as_str(),
                    "profile_updated": profile_updated,
                })),
            )
            .await;
        self.build_user_response_with_permissions(updated).await
    }

    pub async fn update_status(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
        req: UpdateUserStatusRequest,
    ) -> Result<UserResponse, AppError> {
        actor.require_permission("users.update")?;
        validate_dto(&req)?;

        let target_id = parse_object_id(id)?;
        if actor.user_id == target_id {
            return Err(AppError::forbidden(
                "SELF_STATUS_MODIFICATION_FORBIDDEN",
                "Users cannot modify their own account status",
            ));
        }

        let user = self.find_user_or_not_found(target_id).await?;
        let actor_access = self.resolve_fresh_actor_access(actor).await?;
        let target_is_super_admin = self.user_has_super_admin_role(&user).await?;

        if target_is_super_admin && !actor_access.is_super_admin {
            return Err(AppError::forbidden(
                "PRIVILEGE_ESCALATION_DENIED",
                "Only a Super Administrator can change the status of a Super Administrator",
            ));
        }
        self.ensure_actor_can_manage_target(actor, &user).await?;

        let previous_status = user.status;
        let bump_token_version = req.status != AccountStatus::Active;
        let update_result = if req.status != AccountStatus::Active {
            let guard = self.super_admin_lock.acquire().await?;
            let guarded_result = async {
                let fresh_user = self.find_user_or_not_found(target_id).await?;
                self.ensure_actor_can_manage_target(actor, &fresh_user)
                    .await?;
                let fresh_is_sa = self.user_has_super_admin_role(&fresh_user).await?;
                if fresh_is_sa && fresh_user.status == AccountStatus::Active {
                    self.ensure_not_last_active_super_admin().await?;
                }
                self.user_repo
                    .update_status(
                        target_id,
                        req.status,
                        bump_token_version,
                        BsonDateTime::now(),
                    )
                    .await
            }
            .await;
            guard.release().await;
            guarded_result
        } else {
            self.user_repo
                .update_status(
                    target_id,
                    req.status,
                    bump_token_version,
                    BsonDateTime::now(),
                )
                .await
        };
        let updated = update_result?
            .ok_or_else(|| AppError::not_found("USER_NOT_FOUND", "User not found"))?;
        if req.status != AccountStatus::Active {
            if let Err(err) = self
                .refresh_token_repo
                .revoke_all_for_user(updated.id)
                .await
            {
                warn!(
                    user_id = %updated.id,
                    error = %err,
                    "Best-effort refresh token revocation failed after user status update"
                );
            }
            self.permission_cache.invalidate_user(updated.id).await;
        }

        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "user.status_updated",
                    "user",
                    format!(
                        "Changed status for user '{}' from {} to {}",
                        updated.email,
                        previous_status.as_str(),
                        updated.status.as_str()
                    ),
                )
                .with_resource(updated.id.to_hex(), updated.email.clone())
                .with_details(json!({
                    "previous_status": previous_status.as_str(),
                    "status": updated.status.as_str(),
                })),
            )
            .await;

        self.build_user_response_with_permissions(updated).await
    }

    pub async fn delete(&self, actor: &AuthenticatedUser, id: &str) -> Result<(), AppError> {
        actor.require_permission("users.delete")?;
        let target_id = parse_object_id(id)?;

        if actor.user_id == target_id {
            return Err(AppError::forbidden(
                "SELF_DELETE_FORBIDDEN",
                "Users cannot delete their own account through administration endpoints",
            ));
        }

        let user = self.find_user_or_not_found(target_id).await?;
        let actor_access = self.resolve_fresh_actor_access(actor).await?;
        let target_is_super_admin = self.user_has_super_admin_role(&user).await?;

        if target_is_super_admin && !actor_access.is_super_admin {
            return Err(AppError::forbidden(
                "PRIVILEGE_ESCALATION_DENIED",
                "Only a Super Administrator can delete a Super Administrator",
            ));
        }
        self.ensure_actor_can_manage_target(actor, &user).await?;

        let owns_organisations = self
            .organisation_repo
            .count_active_owned_by_user(target_id)
            .await?
            > 0;

        // Always acquire super_admin_lock before org_owner_delete_lock to guarantee deadlock freedom.
        let sa_guard = self.super_admin_lock.acquire().await?;
        let delete_result = async {
            let org_guard = if owns_organisations {
                Some(self.org_owner_delete_lock.acquire().await?)
            } else {
                None
            };
            let inner_result = async {
                let fresh_user = self.find_user_or_not_found(target_id).await?;
                self.ensure_actor_can_manage_target(actor, &fresh_user)
                    .await?;
                let fresh_is_sa = self.user_has_super_admin_role(&fresh_user).await?;
                if fresh_is_sa && fresh_user.status == AccountStatus::Active {
                    self.ensure_not_last_active_super_admin().await?;
                }
                if owns_organisations {
                    validate_user_memberships_for_account_delete(
                        &self.organisation_repo,
                        &self.user_repo,
                        target_id,
                    )
                    .await?;
                }
                self.user_repo.delete(target_id).await
            }
            .await;
            if let Some(guard) = org_guard {
                guard.release().await;
            }
            inner_result
        }
        .await;
        sa_guard.release().await;
        let deleted = delete_result?;
        if !deleted {
            return Err(AppError::not_found("USER_NOT_FOUND", "User not found"));
        }
        // User document is already deleted; run post-delete cleanup best-effort so cache
        // invalidation and audit logging are never skipped on transient downstream errors.
        if let Err(err) = finalize_user_memberships_on_account_delete(
            &self.organisation_repo,
            &self.user_repo,
            &self.audit_service,
            actor,
            target_id,
        )
        .await
        {
            warn!(
                user_id = %target_id,
                error = %err,
                "Best-effort organisation membership finalization failed after admin user deletion"
            );
        }
        if let Err(err) = self.refresh_token_repo.delete_all_for_user(target_id).await {
            warn!(
                user_id = %target_id,
                error = %err,
                "Best-effort refresh token deletion failed after admin user deletion"
            );
        }
        self.permission_cache.invalidate_user(target_id).await;
        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "user.deleted",
                    "user",
                    format!("Deleted user '{}'", user.email),
                )
                .with_resource(user.id.to_hex(), user.email.clone()),
            )
            .await;
        Ok(())
    }

    pub async fn get_roles(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
    ) -> Result<Vec<RoleSummary>, AppError> {
        actor.require_permission("users.read")?;
        let user_id = parse_object_id(id)?;
        let user = self.find_user_or_not_found(user_id).await?;
        let roles = self.role_repo.find_by_ids(&user.roles).await?;
        Ok(roles.iter().map(RoleSummary::from).collect())
    }

    pub async fn update_roles(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
        req: UpdateUserRolesRequest,
    ) -> Result<UserResponse, AppError> {
        actor.require_permission("users.assign_roles")?;
        validate_dto(&req)?;

        let target_id = parse_object_id(id)?;
        let actor_access = self.resolve_fresh_actor_access(actor).await?;
        if actor.user_id == target_id
            && !actor_access.permissions.contains("users.manage_self_roles")
        {
            return Err(AppError::forbidden(
                "SELF_ROLE_MODIFICATION_FORBIDDEN",
                "You are not authorized to modify your own assigned roles",
            ));
        }

        let user = self.find_user_or_not_found(target_id).await?;
        let target_was_super_admin = self.user_has_super_admin_role(&user).await?;

        if target_was_super_admin && !actor_access.is_super_admin {
            return Err(AppError::forbidden(
                "PRIVILEGE_ESCALATION_DENIED",
                "Only a Super Administrator can modify roles of a Super Administrator",
            ));
        }
        self.ensure_actor_can_manage_target(actor, &user).await?;

        let new_roles = self.resolve_and_validate_roles(&req.role_ids).await?;
        self.ensure_actor_can_assign_roles(actor, &new_roles)
            .await?;

        let new_has_super_admin = new_roles.iter().any(|r| r.name == ROLE_SUPER_ADMIN);
        let previous_roles = self.role_repo.find_by_ids(&user.roles).await?;
        let mut previous_role_names: Vec<String> =
            previous_roles.into_iter().map(|r| r.name).collect();
        previous_role_names.sort();

        let new_role_ids: Vec<ObjectId> = new_roles.iter().map(|r| r.id).collect();
        let update_result = if !new_has_super_admin {
            let guard = self.super_admin_lock.acquire().await?;
            let guarded_result = async {
                let fresh_user = self.find_user_or_not_found(target_id).await?;
                self.ensure_actor_can_manage_target(actor, &fresh_user)
                    .await?;
                let fresh_was_sa = self.user_has_super_admin_role(&fresh_user).await?;
                if fresh_was_sa && fresh_user.status == AccountStatus::Active {
                    self.ensure_not_last_active_super_admin().await?;
                }
                self.user_repo
                    .update_roles(target_id, &new_role_ids, BsonDateTime::now())
                    .await
            }
            .await;
            guard.release().await;
            guarded_result
        } else {
            self.user_repo
                .update_roles(target_id, &new_role_ids, BsonDateTime::now())
                .await
        };
        let updated = update_result?
            .ok_or_else(|| AppError::not_found("USER_NOT_FOUND", "User not found"))?;

        // Immediately invalidate permission cache and revoke refresh tokens for security-sensitive changes.
        self.permission_cache.invalidate_user(updated.id).await;
        if let Err(err) = self
            .refresh_token_repo
            .revoke_all_for_user(updated.id)
            .await
        {
            warn!(
                user_id = %updated.id,
                error = %err,
                "Best-effort refresh token revocation failed after role update"
            );
        }

        let mut role_names: Vec<String> = new_roles.iter().map(|r| r.name.clone()).collect();
        role_names.sort();
        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "user.roles_updated",
                    "user",
                    format!("Updated roles for user '{}'", updated.email),
                )
                .with_resource(updated.id.to_hex(), updated.email.clone())
                .with_details(json!({
                    "previous_roles": previous_role_names,
                    "roles": role_names,
                })),
            )
            .await;

        self.build_user_response_with_permissions(updated).await
    }

    pub async fn get_effective_permissions(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
    ) -> Result<Vec<PermissionResponse>, AppError> {
        actor.require_permission("users.read")?;
        let user_id = parse_object_id(id)?;
        let user = self.find_user_or_not_found(user_id).await?;

        let roles = self.role_repo.find_by_ids(&user.roles).await?;
        let perm_ids: Vec<ObjectId> = roles
            .into_iter()
            .flat_map(|r| r.permissions)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        let mut perms = self.permission_repo.find_by_ids(&perm_ids).await?;
        perms.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(perms.into_iter().map(PermissionResponse::from).collect())
    }

    pub async fn get_organisations(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
    ) -> Result<Vec<UserOrganisationSummary>, AppError> {
        actor.require_permission("users.read")?;
        actor.require_permission("organisations.read")?;
        let user_id = parse_object_id(id)?;
        let user = self.find_user_or_not_found(user_id).await?;
        let orgs = self
            .organisation_repo
            .find_by_member_user_id(user.id)
            .await?;

        Ok(orgs
            .into_iter()
            .filter_map(|org| {
                let membership = org.members.iter().find(|m| m.user_id == user.id)?;
                Some(build_user_organisation_summary(&org, membership))
            })
            .collect())
    }

    async fn find_user_or_not_found(&self, id: ObjectId) -> Result<User, AppError> {
        self.user_repo
            .find_by_id(id)
            .await?
            .ok_or_else(|| AppError::not_found("USER_NOT_FOUND", "User not found"))
    }

    async fn resolve_and_validate_roles(&self, role_ids: &[String]) -> Result<Vec<Role>, AppError> {
        let mut parsed_ids = Vec::with_capacity(role_ids.len());
        let mut seen = HashSet::new();
        for raw_id in role_ids {
            let oid = parse_object_id(raw_id)?;
            if seen.insert(oid) {
                parsed_ids.push(oid);
            }
        }

        if parsed_ids.is_empty() {
            return Err(AppError::bad_request(
                "EMPTY_ROLES",
                "At least one valid role ID must be supplied",
            ));
        }

        let roles = self.role_repo.find_by_ids(&parsed_ids).await?;
        if roles.len() != parsed_ids.len() {
            return Err(AppError::bad_request(
                "INVALID_ROLE_REFERENCE",
                "One or more specified role IDs do not exist",
            ));
        }

        Ok(roles)
    }

    async fn resolve_fresh_actor_access(
        &self,
        actor: &AuthenticatedUser,
    ) -> Result<crate::middleware::authorization::ResolvedAccess, AppError> {
        let fresh_actor = self
            .user_repo
            .find_by_id(actor.user_id)
            .await?
            .ok_or_else(|| {
                AppError::unauthorized("INVALID_SESSION", "Account associated with token not found")
            })?;
        let now = BsonDateTime::now();
        if fresh_actor.status != AccountStatus::Active || fresh_actor.is_temporarily_locked(now) {
            return Err(AppError::forbidden(
                "ACCOUNT_INACTIVE",
                "Account is no longer active",
            ));
        }
        self.permission_cache
            .resolve_user_access_uncached(
                &fresh_actor.roles,
                &self.role_repo,
                &self.permission_repo,
            )
            .await
    }

    async fn ensure_actor_can_assign_roles(
        &self,
        actor: &AuthenticatedUser,
        roles: &[Role],
    ) -> Result<(), AppError> {
        let actor_access = self.resolve_fresh_actor_access(actor).await?;
        self.ensure_access_can_assign_roles(&actor_access, roles)
            .await
    }

    async fn ensure_access_can_assign_roles(
        &self,
        actor_access: &crate::middleware::authorization::ResolvedAccess,
        roles: &[Role],
    ) -> Result<(), AppError> {
        if actor_access.is_super_admin {
            return Ok(());
        }

        for role in roles {
            if role.name == ROLE_SUPER_ADMIN {
                return Err(AppError::forbidden(
                    "PRIVILEGE_ESCALATION_DENIED",
                    "Only a Super Administrator can assign the Super Administrator role",
                ));
            }
        }

        let perm_ids: Vec<ObjectId> = roles
            .iter()
            .flat_map(|r| r.permissions.iter().copied())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        let perms = self.permission_repo.find_by_ids(&perm_ids).await?;
        for perm in perms {
            if !actor_access.permissions.contains(&perm.name) {
                return Err(AppError::forbidden(
                    "PRIVILEGE_ESCALATION_DENIED",
                    "Cannot assign a role granting permissions that you do not hold",
                ));
            }
        }

        Ok(())
    }

    async fn ensure_actor_can_manage_target(
        &self,
        actor: &AuthenticatedUser,
        target: &User,
    ) -> Result<(), AppError> {
        if actor.user_id == target.id {
            return Ok(());
        }

        // Resolve both fresh actor and target access directly from DB for security-critical mutation guards.
        let actor_access = self.resolve_fresh_actor_access(actor).await?;
        if actor_access.is_super_admin {
            return Ok(());
        }

        let target_access = self
            .permission_cache
            .resolve_user_access_uncached(&target.roles, &self.role_repo, &self.permission_repo)
            .await?;

        if target_access.is_super_admin {
            return Err(AppError::forbidden(
                "PRIVILEGE_ESCALATION_DENIED",
                "Only a Super Administrator can manage a Super Administrator account",
            ));
        }

        for perm in &target_access.permissions {
            if !actor_access.permissions.contains(perm) {
                return Err(AppError::forbidden(
                    "PRIVILEGE_ESCALATION_DENIED",
                    "Cannot modify or delete an account that holds permissions you do not hold",
                ));
            }
        }

        Ok(())
    }

    async fn user_has_super_admin_role(&self, user: &User) -> Result<bool, AppError> {
        if let Some(sa_role) = self.role_repo.find_by_name(ROLE_SUPER_ADMIN).await? {
            return Ok(user.roles.contains(&sa_role.id));
        }
        Ok(false)
    }

    async fn ensure_not_last_active_super_admin(&self) -> Result<(), AppError> {
        if let Some(sa_role) = self.role_repo.find_by_name(ROLE_SUPER_ADMIN).await? {
            let active_count = self
                .user_repo
                .count_active_users_with_role(sa_role.id)
                .await?;
            if active_count <= 1 {
                return Err(AppError::conflict(
                    "LAST_SUPER_ADMIN_PROTECTED",
                    "Cannot disable, demote, or delete the last active Super Administrator",
                ));
            }
        }
        Ok(())
    }

    async fn build_user_response_with_permissions(
        &self,
        user: User,
    ) -> Result<UserResponse, AppError> {
        let roles = self.role_repo.find_by_ids(&user.roles).await?;
        let summaries: Vec<RoleSummary> = roles.iter().map(RoleSummary::from).collect();

        let resolved = self
            .permission_cache
            .resolve_user_access(user.id, &user.roles, &self.role_repo, &self.permission_repo)
            .await?;
        let mut permissions: Vec<String> = resolved.permissions.into_iter().collect();
        permissions.sort();

        Ok(UserResponse::from_user(user, summaries, Some(permissions)))
    }
}
