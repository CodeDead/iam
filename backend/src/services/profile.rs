use std::sync::Arc;

use chrono::{Duration, Utc};
use mongodb::bson::DateTime as BsonDateTime;
use serde_json::json;
use tracing::warn;
use zeroize::Zeroizing;

use crate::{
    common::{
        errors::AppError,
        validation::{normalize_email, validate_dto},
    },
    config::Settings,
    database::{
        mongodb::{DistributedMutex, chrono_to_bson_dt},
        seed::ROLE_SUPER_ADMIN,
    },
    middleware::{AuthenticatedUser, PermissionCache},
    repository::{
        auth::refresh_token_repository::RefreshTokenRepository,
        organisation::organisation_repository::OrganisationRepository,
        permission::permission_repository::PermissionRepository,
        role::role_repository::RoleRepository,
        user::{dao::user::AccountStatus, user_repository::UserRepository},
    },
    security::password::{hash_password, verify_password},
    services::{
        audit::{AuditEvent, AuditService},
        organisations::{
            finalize_user_memberships_on_account_delete,
            validate_user_memberships_for_account_delete,
        },
    },
    web::dto::{
        profile::{ChangePasswordRequest, DeleteAccountRequest, UpdateProfileRequest},
        roles::RoleSummary,
        users::UserResponse,
    },
};

#[derive(Clone)]
pub struct ProfileService {
    settings: Arc<Settings>,
    user_repo: Arc<dyn UserRepository>,
    role_repo: Arc<dyn RoleRepository>,
    permission_repo: Arc<dyn PermissionRepository>,
    refresh_token_repo: Arc<dyn RefreshTokenRepository>,
    organisation_repo: Arc<dyn OrganisationRepository>,
    permission_cache: PermissionCache,
    audit_service: AuditService,
    super_admin_lock: DistributedMutex,
    org_owner_delete_lock: DistributedMutex,
}

impl ProfileService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        settings: Arc<Settings>,
        user_repo: Arc<dyn UserRepository>,
        role_repo: Arc<dyn RoleRepository>,
        permission_repo: Arc<dyn PermissionRepository>,
        refresh_token_repo: Arc<dyn RefreshTokenRepository>,
        organisation_repo: Arc<dyn OrganisationRepository>,
        permission_cache: PermissionCache,
        audit_service: AuditService,
    ) -> Self {
        Self {
            settings,
            user_repo,
            role_repo,
            permission_repo,
            refresh_token_repo,
            organisation_repo,
            permission_cache,
            audit_service,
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

    pub async fn get_profile(&self, actor: &AuthenticatedUser) -> Result<UserResponse, AppError> {
        actor.require_permission("profile.read")?;
        let user = self
            .user_repo
            .find_by_id(actor.user_id)
            .await?
            .ok_or_else(|| AppError::not_found("USER_NOT_FOUND", "User profile not found"))?;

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

    pub async fn update_profile(
        &self,
        actor: &AuthenticatedUser,
        req: UpdateProfileRequest,
    ) -> Result<(UserResponse, bool), AppError> {
        actor.require_permission("profile.update")?;
        validate_dto(&req)?;
        if let Some(ref profile) = req.profile {
            validate_dto(profile)?;
        }

        let user = self
            .user_repo
            .find_by_id(actor.user_id)
            .await?
            .ok_or_else(|| AppError::not_found("USER_NOT_FOUND", "User profile not found"))?;

        let previous_email = user.email.clone();
        let next_first_name = req.first_name.map(|s| s.trim().to_string());
        let next_last_name = req.last_name.map(|s| s.trim().to_string());
        let next_email = if let Some(email) = req.email {
            let normalized = normalize_email(&email);
            if normalized != user.email {
                let current_password = req.current_password.ok_or_else(|| {
                    AppError::bad_request(
                        "CURRENT_PASSWORD_REQUIRED",
                        "Current password is required to change your email address",
                    )
                })?;
                ensure_not_temporarily_locked(&user)?;
                let valid = verify_password(current_password, user.password_hash.clone()).await?;
                if !valid {
                    self.record_invalid_current_password(actor, &user, "email_change")
                        .await;
                    return Err(AppError::bad_request(
                        "INVALID_CURRENT_PASSWORD",
                        "Current password is incorrect",
                    ));
                }
                if self.user_repo.find_by_email(&normalized).await?.is_some() {
                    return Err(AppError::conflict(
                        "EMAIL_ALREADY_EXISTS",
                        "Another account is already using this email address",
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
        let next_profile = req.profile.map(|p| p.into_patch());

        // Serialize last-Super-Admin verification-transition checks across concurrent requests
        // and re-fetch fresh user state inside the lock to defeat pre-Argon2id TOCTOU races.
        let update_result = if email_changed && self.settings.app.require_email_verification {
            let guard = self.super_admin_lock.acquire().await?;
            let guarded_result = async {
                let fresh_user = self
                    .user_repo
                    .find_by_id(actor.user_id)
                    .await?
                    .ok_or_else(|| {
                        AppError::not_found("USER_NOT_FOUND", "User profile not found")
                    })?;
                self.ensure_not_last_active_super_admin(
                    &fresh_user,
                    "Cannot change email for the last active Super Administrator while email verification is required",
                )
                .await?;
                self.user_repo
                    .update_profile_fields(
                        actor.user_id,
                        Some(user.token_version),
                        next_first_name,
                        next_last_name,
                        next_email,
                        self.settings.app.require_email_verification,
                        next_profile,
                        BsonDateTime::now(),
                    )
                    .await
            }
            .await;
            guard.release().await;
            guarded_result
        } else {
            // Field-scoped atomic $set with status=active (plus token_version & unlocked checks on
            // email change) prevents overwriting concurrent admin disables, lockouts, or revocations.
            self.user_repo
                .update_profile_fields(
                    actor.user_id,
                    email_changed.then_some(user.token_version),
                    next_first_name,
                    next_last_name,
                    next_email,
                    self.settings.app.require_email_verification,
                    next_profile,
                    BsonDateTime::now(),
                )
                .await
        };
        let updated = update_result?.ok_or_else(|| {
            AppError::forbidden(
                "ACCOUNT_INACTIVE",
                "Account is no longer active or session state changed; please retry",
            )
        })?;

        if email_changed {
            if let Err(err) = self
                .refresh_token_repo
                .revoke_all_for_user(updated.id)
                .await
            {
                warn!(
                    user_id = %updated.id,
                    error = %err,
                    "Best-effort refresh token revocation failed after profile email change"
                );
            }
            self.permission_cache.invalidate_user(updated.id).await;
        }

        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "profile.updated",
                    "profile",
                    format!("Updated profile for '{}'", updated.email),
                )
                .with_resource(updated.id.to_hex(), updated.email.clone())
                .with_details(json!({
                    "previous_email": previous_email,
                    "email": updated.email,
                    "email_changed": email_changed,
                    "first_name": updated.first_name,
                    "last_name": updated.last_name,
                })),
            )
            .await;

        let roles = self.role_repo.find_by_ids(&updated.roles).await?;
        let summaries: Vec<RoleSummary> = roles.iter().map(RoleSummary::from).collect();
        let resolved = self
            .permission_cache
            .resolve_user_access(
                updated.id,
                &updated.roles,
                &self.role_repo,
                &self.permission_repo,
            )
            .await?;
        let mut permissions: Vec<String> = resolved.permissions.into_iter().collect();
        permissions.sort();

        Ok((
            UserResponse::from_user(updated, summaries, Some(permissions)),
            email_changed,
        ))
    }

    pub async fn change_password(
        &self,
        actor: &AuthenticatedUser,
        req: ChangePasswordRequest,
    ) -> Result<(), AppError> {
        actor.require_permission("profile.update")?;
        validate_dto(&req)?;

        let current_password = Zeroizing::new(req.current_password);
        let new_password = Zeroizing::new(req.new_password);

        let user = self
            .user_repo
            .find_by_id(actor.user_id)
            .await?
            .ok_or_else(|| AppError::not_found("USER_NOT_FOUND", "User not found"))?;

        ensure_not_temporarily_locked(&user)?;
        let valid =
            verify_password((*current_password).clone(), user.password_hash.clone()).await?;
        if !valid {
            self.record_invalid_current_password(actor, &user, "password_change")
                .await;
            return Err(AppError::bad_request(
                "INVALID_CURRENT_PASSWORD",
                "Current password is incorrect",
            ));
        }

        if *current_password == *new_password {
            return Err(AppError::bad_request(
                "SAME_PASSWORD",
                "New password must differ from your current password",
            ));
        }

        let new_hash = hash_password((*new_password).clone()).await?;
        // Atomic $set + $inc guarded on active status, token_version, and unlocked state prevents
        // stale sessions from overwriting concurrent revocations, lockouts, or disables.
        let updated = self
            .user_repo
            .update_password(user.id, user.token_version, &new_hash, BsonDateTime::now())
            .await?;
        if !updated {
            return Err(AppError::forbidden(
                "ACCOUNT_INACTIVE",
                "Account is no longer active or session was revoked; cannot update password",
            ));
        }
        if let Err(err) = self.refresh_token_repo.revoke_all_for_user(user.id).await {
            warn!(
                user_id = %user.id,
                error = %err,
                "Best-effort refresh token revocation failed after password change"
            );
        }
        self.permission_cache.invalidate_user(user.id).await;

        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "profile.password_changed",
                    "profile",
                    format!("Changed password for '{}'", user.email),
                )
                .with_resource(user.id.to_hex(), user.email.clone()),
            )
            .await;

        Ok(())
    }

    pub async fn delete_account(
        &self,
        actor: &AuthenticatedUser,
        req: DeleteAccountRequest,
    ) -> Result<(), AppError> {
        actor.require_permission("profile.delete")?;
        validate_dto(&req)?;

        let user = self
            .user_repo
            .find_by_id(actor.user_id)
            .await?
            .ok_or_else(|| AppError::not_found("USER_NOT_FOUND", "User not found"))?;

        ensure_not_temporarily_locked(&user)?;
        let valid = verify_password(req.current_password, user.password_hash.clone()).await?;
        if !valid {
            self.record_invalid_current_password(actor, &user, "account_delete")
                .await;
            return Err(AppError::bad_request(
                "INVALID_CURRENT_PASSWORD",
                "Current password is incorrect",
            ));
        }

        // Acquire super_admin_lock only when deleting a Super Administrator (concurrent promotion
        // bumps token_version, causing delete_if_active to fail safely) and org_owner_delete_lock
        // only when the user actively owns at least one organisation (serializing concurrent
        // co-owner deletions so a shared org can never be left ownerless). Always acquire
        // super_admin_lock before org_owner_delete_lock to prevent deadlocks.
        let is_super_admin_target = self
            .role_repo
            .find_by_name(ROLE_SUPER_ADMIN)
            .await?
            .is_some_and(|sa_role| user.roles.contains(&sa_role.id));
        let owns_organisations = self
            .organisation_repo
            .count_active_owned_by_user(user.id)
            .await?
            > 0;

        let sa_guard = if is_super_admin_target {
            Some(self.super_admin_lock.acquire().await?)
        } else {
            None
        };
        let delete_result = async {
            let org_guard = if owns_organisations {
                Some(self.org_owner_delete_lock.acquire().await?)
            } else {
                None
            };
            let inner_result = async {
                if is_super_admin_target {
                    let fresh_user =
                        self.user_repo.find_by_id(user.id).await?.ok_or_else(|| {
                            AppError::not_found("USER_NOT_FOUND", "User not found")
                        })?;
                    self.ensure_not_last_active_super_admin(
                        &fresh_user,
                        "Cannot delete the last active Super Administrator account",
                    )
                    .await?;
                }
                if owns_organisations {
                    validate_user_memberships_for_account_delete(
                        &self.organisation_repo,
                        &self.user_repo,
                        user.id,
                    )
                    .await?;
                }
                self.user_repo
                    .delete_if_active(user.id, user.token_version, BsonDateTime::now())
                    .await
            }
            .await;
            if let Some(guard) = org_guard {
                guard.release().await;
            }
            inner_result
        }
        .await;
        if let Some(guard) = sa_guard {
            guard.release().await;
        }
        let deleted = delete_result?;
        if !deleted {
            if self.user_repo.find_by_id(user.id).await?.is_some() {
                return Err(AppError::forbidden(
                    "ACCOUNT_INACTIVE",
                    "Account is no longer active or session was revoked and cannot be deleted",
                ));
            }
            return Err(AppError::not_found("USER_NOT_FOUND", "User not found"));
        }
        // User record is already deleted; run post-delete cleanup best-effort so cache invalidation
        // and audit logging are never skipped on a transient downstream failure.
        if let Err(err) = finalize_user_memberships_on_account_delete(
            &self.organisation_repo,
            &self.user_repo,
            &self.audit_service,
            actor,
            user.id,
        )
        .await
        {
            warn!(
                user_id = %user.id,
                error = %err,
                "Best-effort organisation membership finalization failed after account deletion"
            );
        }
        if let Err(err) = self.refresh_token_repo.delete_all_for_user(user.id).await {
            warn!(
                user_id = %user.id,
                error = %err,
                "Best-effort refresh token deletion failed after account deletion"
            );
        }
        self.permission_cache.invalidate_user(user.id).await;

        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "profile.account_deleted",
                    "profile",
                    format!("Deleted own account '{}'", user.email),
                )
                .with_resource(user.id.to_hex(), user.email.clone()),
            )
            .await;

        Ok(())
    }

    async fn ensure_not_last_active_super_admin(
        &self,
        user: &crate::repository::user::dao::user::User,
        message: &str,
    ) -> Result<(), AppError> {
        if let Some(sa_role) = self.role_repo.find_by_name(ROLE_SUPER_ADMIN).await?
            && user.roles.contains(&sa_role.id)
            && user.status == AccountStatus::Active
        {
            let active_count = self
                .user_repo
                .count_active_users_with_role(sa_role.id)
                .await?;
            if active_count <= 1 {
                return Err(AppError::conflict("LAST_SUPER_ADMIN_PROTECTED", message));
            }
        }
        Ok(())
    }

    async fn record_invalid_current_password(
        &self,
        actor: &AuthenticatedUser,
        user: &crate::repository::user::dao::user::User,
        operation: &str,
    ) {
        let max_attempts = self.settings.app.max_failed_login_attempts;
        if max_attempts > 0 {
            let now = BsonDateTime::now();
            let lockout_secs =
                i64::try_from(self.settings.app.account_lockout_seconds).unwrap_or(900);
            let lockout_until = chrono_to_bson_dt(Utc::now() + Duration::seconds(lockout_secs));
            match self
                .user_repo
                .record_failed_login(user.id, now, max_attempts, lockout_until)
                .await
            {
                Ok(Some(after_fail))
                    if after_fail.failed_login_attempts >= max_attempts
                        && after_fail.is_temporarily_locked(now) =>
                {
                    // Revoke active sessions whenever failed password confirmations reach lockout
                    // (even if the account was already locked via /auth/login before this attempt).
                    if let Err(err) = self.user_repo.increment_token_version(user.id, now).await {
                        warn!(
                            user_id = %user.id,
                            error = %err,
                            "Failed to increment token_version during profile password lockout"
                        );
                    }
                    if let Err(err) = self.refresh_token_repo.revoke_all_for_user(user.id).await {
                        warn!(
                            user_id = %user.id,
                            error = %err,
                            "Failed to revoke refresh tokens during profile password lockout"
                        );
                    }
                    self.permission_cache.invalidate_user(user.id).await;
                    self.audit_service
                        .record(
                            AuditEvent::by_actor(
                                actor,
                                "auth.account_locked",
                                "auth",
                                format!(
                                    "Temporarily locked account '{}' after {} failed password verification attempts",
                                    user.email, after_fail.failed_login_attempts
                                ),
                            )
                            .with_resource(user.id.to_hex(), user.email.clone())
                            .with_details(json!({
                                "operation": operation,
                                "failed_login_attempts": after_fail.failed_login_attempts,
                                "lockout_seconds": self.settings.app.account_lockout_seconds,
                            }))
                            .as_warning(),
                        )
                        .await;
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(
                        user_id = %user.id,
                        operation,
                        error = %err,
                        "Failed to record invalid current password attempt"
                    );
                }
            }
        }

        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "profile.password_verification_failed",
                    "profile",
                    format!(
                        "Failed current password verification for '{}' during {operation}",
                        user.email
                    ),
                )
                .with_resource(user.id.to_hex(), user.email.clone())
                .with_details(json!({ "operation": operation }))
                .as_warning(),
            )
            .await;
    }
}

fn ensure_not_temporarily_locked(
    user: &crate::repository::user::dao::user::User,
) -> Result<(), AppError> {
    if user.is_temporarily_locked(BsonDateTime::now()) {
        return Err(AppError::forbidden(
            "ACCOUNT_TEMPORARILY_LOCKED",
            "Account is temporarily locked due to too many failed password attempts; please try again later",
        ));
    }
    Ok(())
}
