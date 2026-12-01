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
        validation::{parse_object_id, validate_dto},
    },
    database::seed::{ROLE_ADMIN, ROLE_MODERATOR, ROLE_SUPER_ADMIN, ROLE_USER},
    middleware::{AuthenticatedUser, PermissionCache},
    repository::{
        permission::{dao::permission::Permission, permission_repository::PermissionRepository},
        role::{
            dao::role::Role,
            role_repository::{RoleFilter, RoleRepository},
        },
        user::user_repository::UserRepository,
    },
    services::audit::{AuditEvent, AuditService},
    web::dto::{
        permissions::PermissionResponse,
        roles::{
            CreateRoleRequest, ListRolesQuery, RoleResponse, RoleSummary,
            UpdateRolePermissionsRequest, UpdateRoleRequest,
        },
        users::UserResponse,
    },
};

const REQUIRED_SUPER_ADMIN_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.update",
    "users.assign_roles",
    "roles.read",
    "roles.update",
    "permissions.read",
];

#[derive(Clone)]
pub struct RoleService {
    role_repo: Arc<dyn RoleRepository>,
    permission_repo: Arc<dyn PermissionRepository>,
    user_repo: Arc<dyn UserRepository>,
    permission_cache: PermissionCache,
    audit_service: AuditService,
}

impl RoleService {
    pub fn new(
        role_repo: Arc<dyn RoleRepository>,
        permission_repo: Arc<dyn PermissionRepository>,
        user_repo: Arc<dyn UserRepository>,
        permission_cache: PermissionCache,
        audit_service: AuditService,
    ) -> Self {
        Self {
            role_repo,
            permission_repo,
            user_repo,
            permission_cache,
            audit_service,
        }
    }

    pub async fn list(
        &self,
        actor: &AuthenticatedUser,
        query: ListRolesQuery,
    ) -> Result<PaginatedResponse<RoleResponse>, AppError> {
        actor.require_permission("roles.read")?;

        let pagination = PaginationParams {
            page: query.page,
            page_size: query.page_size,
            sort_by: query.sort_by,
            sort_order: query.sort_order,
        };

        let filter = RoleFilter {
            search: query.search,
            skip: pagination.skip(),
            limit: pagination.normalized_page_size(),
            sort_by: pagination
                .sort_by
                .clone()
                .unwrap_or_else(|| "name".to_string()),
            sort_order: pagination.sort_order,
        };

        let (roles, total) = self.role_repo.find_all(&filter).await?;
        let items: Vec<RoleResponse> = roles
            .into_iter()
            .map(|r| RoleResponse::from_role(r, None))
            .collect();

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
    ) -> Result<RoleResponse, AppError> {
        actor.require_permission("roles.read")?;
        let role_id = parse_object_id(id)?;
        let role = self.find_role_or_not_found(role_id).await?;
        let perms = self.load_role_permissions(&role).await?;
        Ok(RoleResponse::from_role(role, Some(perms)))
    }

    pub async fn create(
        &self,
        actor: &AuthenticatedUser,
        req: CreateRoleRequest,
    ) -> Result<RoleResponse, AppError> {
        actor.require_permission("roles.create")?;
        validate_dto(&req)?;

        let name = req.name.trim().to_string();
        if is_reserved_system_role_name(&name)
            || self.role_repo.find_by_name(&name).await?.is_some()
        {
            return Err(AppError::conflict(
                "ROLE_ALREADY_EXISTS",
                format!("A role named '{name}' already exists"),
            ));
        }

        let permissions = self
            .resolve_and_validate_permissions(&req.permission_ids)
            .await?;
        self.ensure_actor_holds_permissions(actor, &permissions)
            .await?;

        let now = BsonDateTime::now();
        let role = Role {
            id: ObjectId::new(),
            name,
            description: req.description.trim().to_string(),
            permissions: permissions.iter().map(|p| p.id).collect(),
            is_system: false,
            version: 0,
            created_at: now,
            updated_at: now,
        };

        let created = self.role_repo.create(&role).await?;
        let mut perm_names: Vec<String> = permissions.iter().map(|p| p.name.clone()).collect();
        perm_names.sort();
        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "role.created",
                    "role",
                    format!("Created role '{}'", created.name),
                )
                .with_resource(created.id.to_hex(), created.name.clone())
                .with_details(json!({
                    "description": created.description,
                    "permissions": perm_names,
                })),
            )
            .await;

        let perm_dtos: Vec<PermissionResponse> = permissions
            .into_iter()
            .map(PermissionResponse::from)
            .collect();
        Ok(RoleResponse::from_role(created, Some(perm_dtos)))
    }

    pub async fn update(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
        req: UpdateRoleRequest,
    ) -> Result<RoleResponse, AppError> {
        actor.require_permission("roles.update")?;
        validate_dto(&req)?;

        let role_id = parse_object_id(id)?;
        let role = self.find_role_or_not_found(role_id).await?;
        let actor_access = self
            .permission_cache
            .resolve_user_access_uncached(&actor.role_ids, &self.role_repo, &self.permission_repo)
            .await?;

        if role.name == ROLE_SUPER_ADMIN && !actor_access.is_super_admin {
            return Err(AppError::forbidden(
                "PRIVILEGE_ESCALATION_DENIED",
                "Only a Super Administrator can modify the Super Administrator role",
            ));
        }
        if role.is_system && !actor_access.is_super_admin {
            return Err(AppError::forbidden(
                "SYSTEM_ROLE_PROTECTED",
                "Only a Super Administrator can modify protected system roles",
            ));
        }
        self.ensure_actor_can_manage_existing_role(actor, &role)
            .await?;

        let previous_name = role.name.clone();
        let next_name = if let Some(new_name) = req.name {
            let trimmed = new_name.trim().to_string();
            if trimmed != role.name {
                if role.is_system {
                    return Err(AppError::forbidden(
                        "SYSTEM_ROLE_PROTECTED",
                        "Protected system roles cannot be renamed",
                    ));
                }
                let conflicts_with_other = self
                    .role_repo
                    .find_by_name(&trimmed)
                    .await?
                    .is_some_and(|existing| existing.id != role.id);
                if is_reserved_system_role_name(&trimmed) || conflicts_with_other {
                    return Err(AppError::conflict(
                        "ROLE_ALREADY_EXISTS",
                        format!("A role named '{trimmed}' already exists"),
                    ));
                }
                Some(trimmed)
            } else {
                None
            }
        } else {
            None
        };
        let next_description = req.description.map(|d| d.trim().to_string());

        let updated = match self
            .role_repo
            .update_metadata(
                role_id,
                role.version,
                next_name,
                next_description,
                BsonDateTime::now(),
            )
            .await?
        {
            Some(updated) => updated,
            None => {
                if self.role_repo.find_by_id(role_id).await?.is_some() {
                    return Err(AppError::conflict(
                        "CONCURRENT_MODIFICATION",
                        "Role was modified concurrently by another request; please retry",
                    ));
                }
                return Err(AppError::not_found("ROLE_NOT_FOUND", "Role not found"));
            }
        };
        self.permission_cache.invalidate_all().await;
        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "role.updated",
                    "role",
                    format!("Updated role '{}'", updated.name),
                )
                .with_resource(updated.id.to_hex(), updated.name.clone())
                .with_details(json!({
                    "previous_name": previous_name,
                    "name": updated.name,
                    "description": updated.description,
                })),
            )
            .await;

        let perms = self.load_role_permissions(&updated).await?;
        Ok(RoleResponse::from_role(updated, Some(perms)))
    }

    pub async fn delete(&self, actor: &AuthenticatedUser, id: &str) -> Result<(), AppError> {
        actor.require_permission("roles.delete")?;
        let role_id = parse_object_id(id)?;
        let role = self.find_role_or_not_found(role_id).await?;

        if role.is_system {
            return Err(AppError::forbidden(
                "SYSTEM_ROLE_PROTECTED",
                "Protected system roles cannot be deleted",
            ));
        }
        self.ensure_actor_can_manage_existing_role(actor, &role)
            .await?;

        let fallback_role = self.role_repo.find_by_name(ROLE_USER).await?;
        let actor_access = self
            .permission_cache
            .resolve_user_access_uncached(&actor.role_ids, &self.role_repo, &self.permission_repo)
            .await?;
        if !actor_access.is_super_admin
            && let Some(ref fallback) = fallback_role
        {
            let fallback_perms = self
                .permission_repo
                .find_by_ids(&fallback.permissions)
                .await?;
            self.ensure_actor_holds_permissions(actor, &fallback_perms)
                .await?;
        }
        let fallback_role_id = fallback_role.map(|r| r.id);

        let deleted = self.role_repo.delete(role_id, role.version).await?;
        if !deleted {
            if self.role_repo.find_by_id(role_id).await?.is_some() {
                return Err(AppError::conflict(
                    "CONCURRENT_MODIFICATION",
                    "Role was modified concurrently by another request; please retry",
                ));
            }
            return Err(AppError::not_found("ROLE_NOT_FOUND", "Role not found"));
        }
        if let Err(err) = self
            .user_repo
            .remove_role_from_all_users(role_id, fallback_role_id)
            .await
        {
            warn!(
                role_id = %role_id,
                error = %err,
                "Best-effort user role cleanup failed after role deletion"
            );
        }
        self.permission_cache.invalidate_all().await;
        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "role.deleted",
                    "role",
                    format!("Deleted role '{}'", role.name),
                )
                .with_resource(role.id.to_hex(), role.name.clone()),
            )
            .await;
        Ok(())
    }

    pub async fn get_permissions(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
    ) -> Result<Vec<PermissionResponse>, AppError> {
        actor.require_permission("roles.read")?;
        let role_id = parse_object_id(id)?;
        let role = self.find_role_or_not_found(role_id).await?;
        self.load_role_permissions(&role).await
    }

    pub async fn update_permissions(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
        req: UpdateRolePermissionsRequest,
    ) -> Result<RoleResponse, AppError> {
        actor.require_permission("roles.update")?;
        validate_dto(&req)?;

        let role_id = parse_object_id(id)?;
        let role = self.find_role_or_not_found(role_id).await?;
        let actor_access = self
            .permission_cache
            .resolve_user_access_uncached(&actor.role_ids, &self.role_repo, &self.permission_repo)
            .await?;

        if role.name == ROLE_SUPER_ADMIN && !actor_access.is_super_admin {
            return Err(AppError::forbidden(
                "PRIVILEGE_ESCALATION_DENIED",
                "Only a Super Administrator can modify Super Administrator permissions",
            ));
        }
        if role.is_system && !actor_access.is_super_admin {
            return Err(AppError::forbidden(
                "SYSTEM_ROLE_PROTECTED",
                "Only a Super Administrator can modify permissions of protected system roles",
            ));
        }
        self.ensure_actor_can_manage_existing_role(actor, &role)
            .await?;

        let permissions = self
            .resolve_and_validate_permissions(&req.permission_ids)
            .await?;
        self.ensure_actor_holds_permissions(actor, &permissions)
            .await?;

        if role.name == ROLE_SUPER_ADMIN {
            let names: HashSet<&str> = permissions.iter().map(|p| p.name.as_str()).collect();
            for required in REQUIRED_SUPER_ADMIN_PERMISSIONS {
                if !names.contains(required) {
                    return Err(AppError::bad_request(
                        "SUPER_ADMIN_CORE_PERMISSIONS_REQUIRED",
                        format!(
                            "Super Administrator role must retain core permission '{required}'"
                        ),
                    ));
                }
            }
        }

        let previous_perms = self.permission_repo.find_by_ids(&role.permissions).await?;
        let mut previous_perm_names: Vec<String> =
            previous_perms.into_iter().map(|p| p.name).collect();
        previous_perm_names.sort();

        let next_perm_ids: Vec<ObjectId> = permissions.iter().map(|p| p.id).collect();
        let updated = match self
            .role_repo
            .update_permissions(role_id, role.version, &next_perm_ids, BsonDateTime::now())
            .await?
        {
            Some(updated) => updated,
            None => {
                if self.role_repo.find_by_id(role_id).await?.is_some() {
                    return Err(AppError::conflict(
                        "CONCURRENT_MODIFICATION",
                        "Role was modified concurrently by another request; please retry",
                    ));
                }
                return Err(AppError::not_found("ROLE_NOT_FOUND", "Role not found"));
            }
        };
        self.permission_cache.invalidate_all().await;

        let mut perm_dtos: Vec<PermissionResponse> = permissions
            .into_iter()
            .map(PermissionResponse::from)
            .collect();
        perm_dtos.sort_by(|a, b| a.name.cmp(&b.name));
        let perm_names: Vec<String> = perm_dtos.iter().map(|p| p.name.clone()).collect();
        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "role.permissions_updated",
                    "role",
                    format!(
                        "Updated permissions for role '{}' ({} permissions)",
                        updated.name,
                        perm_names.len()
                    ),
                )
                .with_resource(updated.id.to_hex(), updated.name.clone())
                .with_details(json!({
                    "previous_permissions": previous_perm_names,
                    "permissions": perm_names,
                })),
            )
            .await;

        Ok(RoleResponse::from_role(updated, Some(perm_dtos)))
    }

    pub async fn get_assigned_users(
        &self,
        actor: &AuthenticatedUser,
        id: &str,
    ) -> Result<Vec<UserResponse>, AppError> {
        actor.require_all_permissions(&["roles.read", "users.read"])?;
        let role_id = parse_object_id(id)?;
        let role = self.find_role_or_not_found(role_id).await?;
        let users = self.user_repo.find_by_role_id(role.id).await?;

        let all_role_ids: Vec<ObjectId> = users
            .iter()
            .flat_map(|u| u.roles.iter().copied())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let all_roles = self.role_repo.find_by_ids(&all_role_ids).await?;
        let role_map: HashMap<ObjectId, &Role> = all_roles.iter().map(|r| (r.id, r)).collect();

        Ok(users
            .into_iter()
            .map(|u| {
                let summaries: Vec<RoleSummary> = u
                    .roles
                    .iter()
                    .filter_map(|rid| role_map.get(rid).map(|r| RoleSummary::from(*r)))
                    .collect();
                UserResponse::from_user(u, summaries, None)
            })
            .collect())
    }

    async fn find_role_or_not_found(&self, id: ObjectId) -> Result<Role, AppError> {
        self.role_repo
            .find_by_id(id)
            .await?
            .ok_or_else(|| AppError::not_found("ROLE_NOT_FOUND", "Role not found"))
    }

    async fn load_role_permissions(
        &self,
        role: &Role,
    ) -> Result<Vec<PermissionResponse>, AppError> {
        let mut perms = self.permission_repo.find_by_ids(&role.permissions).await?;
        perms.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(perms.into_iter().map(PermissionResponse::from).collect())
    }

    async fn resolve_and_validate_permissions(
        &self,
        permission_ids: &[String],
    ) -> Result<Vec<Permission>, AppError> {
        let mut parsed_ids = Vec::with_capacity(permission_ids.len());
        let mut seen = HashSet::new();
        for raw_id in permission_ids {
            let oid = parse_object_id(raw_id)?;
            if seen.insert(oid) {
                parsed_ids.push(oid);
            }
        }

        if parsed_ids.is_empty() {
            return Ok(Vec::new());
        }

        let perms = self.permission_repo.find_by_ids(&parsed_ids).await?;
        if perms.len() != parsed_ids.len() {
            return Err(AppError::bad_request(
                "INVALID_PERMISSION_REFERENCE",
                "One or more specified permission IDs do not exist",
            ));
        }

        Ok(perms)
    }

    async fn ensure_actor_can_manage_existing_role(
        &self,
        actor: &AuthenticatedUser,
        role: &Role,
    ) -> Result<(), AppError> {
        let actor_access = self
            .permission_cache
            .resolve_user_access_uncached(&actor.role_ids, &self.role_repo, &self.permission_repo)
            .await?;
        if actor_access.is_super_admin {
            return Ok(());
        }

        if role.permissions.is_empty() {
            return Ok(());
        }

        let existing_perms = self.permission_repo.find_by_ids(&role.permissions).await?;
        for perm in existing_perms {
            if !actor_access.permissions.contains(&perm.name) {
                return Err(AppError::forbidden(
                    "PRIVILEGE_ESCALATION_DENIED",
                    "Cannot modify or delete a role containing permissions that you do not hold",
                ));
            }
        }

        Ok(())
    }

    async fn ensure_actor_holds_permissions(
        &self,
        actor: &AuthenticatedUser,
        permissions: &[Permission],
    ) -> Result<(), AppError> {
        let actor_access = self
            .permission_cache
            .resolve_user_access_uncached(&actor.role_ids, &self.role_repo, &self.permission_repo)
            .await?;
        if actor_access.is_super_admin {
            return Ok(());
        }

        for perm in permissions {
            if !actor_access.permissions.contains(&perm.name) {
                return Err(AppError::forbidden(
                    "PRIVILEGE_ESCALATION_DENIED",
                    "Cannot grant permissions that you do not hold",
                ));
            }
        }

        Ok(())
    }
}

fn is_reserved_system_role_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(ROLE_SUPER_ADMIN)
        || name.eq_ignore_ascii_case(ROLE_ADMIN)
        || name.eq_ignore_ascii_case(ROLE_MODERATOR)
        || name.eq_ignore_ascii_case(ROLE_USER)
}
