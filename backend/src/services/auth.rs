use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use mongodb::bson::{DateTime as BsonDateTime, oid::ObjectId};
use serde_json::json;
use tracing::warn;
use uuid::Uuid;

use crate::{
    common::{
        errors::AppError,
        validation::{normalize_email, validate_dto},
    },
    config::Settings,
    database::{
        mongodb::{bson_dt_to_chrono, chrono_to_bson_dt},
        seed::ROLE_USER,
    },
    middleware::{AuthenticatedUser, PermissionCache},
    repository::{
        auth::{
            dao::refresh_token::{RefreshToken, RefreshTokenTransport},
            refresh_token_repository::RefreshTokenRepository,
        },
        organisation::{
            dao::organisation::{
                Organisation, OrganisationMember, OrganisationMemberRole, OrganisationMemberStatus,
            },
            organisation_repository::OrganisationRepository,
        },
        permission::permission_repository::PermissionRepository,
        role::role_repository::RoleRepository,
        user::{
            dao::user::{AccountStatus, User, UserProfileInfo},
            user_repository::UserRepository,
        },
    },
    security::{
        csrf::{constant_time_eq, generate_opaque_token, sha256_hex},
        jwt::{JWT_LEEWAY_SECONDS, JwtService},
        password::{hash_password, verify_dummy_password, verify_password},
    },
    services::audit::{AuditEvent, AuditService},
    web::dto::{
        auth::{AuthTokenResponse, LoginRequest, MeResponse, RegisterRequest},
        organisations::UserOrganisationSummary,
        roles::RoleSummary,
        users::UserResponse,
    },
};

const MAX_REVOKED_TOKENS_PER_FAMILY: usize = 5;

pub struct AuthSession {
    pub response: AuthTokenResponse,
    pub transport: RefreshTokenTransport,
    pub raw_refresh_token: Option<String>,
    pub csrf_token: Option<String>,
}

#[derive(Clone)]
pub struct AuthService {
    settings: Arc<Settings>,
    jwt_service: Arc<JwtService>,
    user_repo: Arc<dyn UserRepository>,
    role_repo: Arc<dyn RoleRepository>,
    permission_repo: Arc<dyn PermissionRepository>,
    refresh_token_repo: Arc<dyn RefreshTokenRepository>,
    organisation_repo: Arc<dyn OrganisationRepository>,
    permission_cache: PermissionCache,
    audit_service: AuditService,
}

impl AuthService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        settings: Arc<Settings>,
        jwt_service: Arc<JwtService>,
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
            jwt_service,
            user_repo,
            role_repo,
            permission_repo,
            refresh_token_repo,
            organisation_repo,
            permission_cache,
            audit_service,
        }
    }

    pub async fn register(
        &self,
        req: RegisterRequest,
        transport: RefreshTokenTransport,
        user_agent: Option<String>,
        ip_address: Option<String>,
    ) -> Result<AuthSession, AppError> {
        validate_dto(&req)?;

        let email = normalize_email(&req.email);
        if self.user_repo.find_by_email(&email).await?.is_some() {
            return Err(AppError::conflict(
                "EMAIL_ALREADY_EXISTS",
                "An account with this email address already exists",
            ));
        }

        let organisation_name = req
            .organisation_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(ToString::to_string);

        if let Some(ref org_name) = organisation_name {
            if self.settings.app.require_email_verification {
                return Err(AppError::bad_request(
                    "ORGANISATION_REQUIRES_VERIFIED_ACCOUNT",
                    "Verify your email address before creating an organisation",
                ));
            }
            if self
                .organisation_repo
                .find_by_name(org_name)
                .await?
                .is_some()
            {
                return Err(AppError::conflict(
                    "ORGANISATION_ALREADY_EXISTS",
                    "An organisation with this name already exists",
                ));
            }
        }

        let default_role = self
            .role_repo
            .find_by_name(ROLE_USER)
            .await?
            .ok_or_else(|| AppError::internal("Default 'User' role is missing from database"))?;

        let password_hash = hash_password(req.password).await?;
        let now = BsonDateTime::now();

        let status = if self.settings.app.require_email_verification {
            AccountStatus::PendingVerification
        } else {
            AccountStatus::Active
        };

        let user = User {
            id: ObjectId::new(),
            first_name: req.first_name.trim().to_string(),
            last_name: req.last_name.trim().to_string(),
            email,
            password_hash,
            status,
            email_verified: false,
            roles: vec![default_role.id],
            token_version: 1,
            failed_login_attempts: 0,
            locked_until: None,
            profile: UserProfileInfo::default(),
            created_at: now,
            updated_at: now,
            last_login_at: (status == AccountStatus::Active).then_some(now),
        };

        let created = self.user_repo.create(&user).await?;
        let created_id = created.id;
        let created_email = created.email.clone();

        let created_org_summary = if let Some(org_name) = organisation_name {
            let org = Organisation {
                id: ObjectId::new(),
                name: org_name,
                members: vec![OrganisationMember {
                    user_id: created_id,
                    role: OrganisationMemberRole::Owner,
                    status: OrganisationMemberStatus::Active,
                    joined_at: now,
                }],
                version: 0,
                created_at: now,
                updated_at: now,
            };
            let created_org = match self.organisation_repo.create(&org).await {
                Ok(created_org) => created_org,
                Err(err) => {
                    // Compensating rollback so failed org creation never leaves an orphaned user.
                    if let Err(rollback_err) = self.user_repo.delete(created_id).await {
                        warn!(
                            user_id = %created_id,
                            error = %rollback_err,
                            "Compensating user rollback failed after organisation creation error"
                        );
                    }
                    return Err(err);
                }
            };
            self.audit_service
                .record(
                    AuditEvent::system(
                        "organisation.created",
                        "organisation",
                        format!(
                            "Registered organisation '{}' by '{}'",
                            created_org.name, created_email
                        ),
                    )
                    .with_actor(Some(created_id), Some(created_email.clone()))
                    .with_resource(created_org.id.to_hex(), created_org.name.clone())
                    .with_details(json!({
                        "name": created_org.name,
                        "member_count": 1,
                        "via": "registration",
                    })),
                )
                .await;

            Some(UserOrganisationSummary {
                id: created_org.id.to_hex(),
                name: created_org.name,
                role: OrganisationMemberRole::Owner,
                status: OrganisationMemberStatus::Active,
                member_count: 1,
                active_member_count: 1,
                active_owner_count: 1,
                joined_at: bson_dt_to_chrono(now),
                created_at: bson_dt_to_chrono(created_org.created_at),
            })
        } else {
            None
        };

        let mut session = if status == AccountStatus::Active {
            let family_id = Uuid::new_v4().to_string();
            self.issue_session(
                created,
                family_id,
                transport,
                user_agent.clone(),
                ip_address.clone(),
            )
            .await?
        } else {
            // Do not mint tokens, cookies, or refresh sessions for unverified accounts.
            let (role_summaries, permissions) = self.load_roles_and_permissions(&created).await?;
            let user_response =
                UserResponse::from_user(created, role_summaries, Some(permissions.clone()));
            AuthSession {
                response: AuthTokenResponse {
                    access_token: String::new(),
                    token_type: "None".to_string(),
                    expires_in: 0,
                    expires_at: Utc::now(),
                    refresh_token: None,
                    refresh_expires_in: None,
                    refresh_expires_at: None,
                    csrf_token: None,
                    user: user_response,
                    permissions,
                    organisation: None,
                },
                transport,
                raw_refresh_token: None,
                csrf_token: None,
            }
        };
        session.response.organisation = created_org_summary;

        self.audit_service
            .record(
                AuditEvent::system(
                    "auth.registered",
                    "auth",
                    format!("Registered new account '{created_email}'"),
                )
                .with_actor(Some(created_id), Some(created_email.clone()))
                .with_resource(created_id.to_hex(), created_email)
                .with_details(json!({
                    "transport": transport.as_str(),
                    "ip_address": ip_address,
                    "user_agent": user_agent,
                })),
            )
            .await;

        Ok(session)
    }

    pub async fn login(
        &self,
        req: LoginRequest,
        transport: RefreshTokenTransport,
        user_agent: Option<String>,
        ip_address: Option<String>,
    ) -> Result<AuthSession, AppError> {
        validate_dto(&req)?;

        let email = normalize_email(&req.email);
        let Some(user) = self.user_repo.find_by_email(&email).await? else {
            // Equalize Argon2id latency and overload status for unknown emails to prevent user enumeration.
            verify_dummy_password(req.password).await?;
            self.audit_service
                .record(
                    AuditEvent::system(
                        "auth.login_failed",
                        "auth",
                        format!("Failed login attempt for '{email}'"),
                    )
                    .with_actor(None, Some(email.clone()))
                    .with_details(json!({
                        "reason": "invalid_credentials",
                        "ip_address": ip_address,
                        "user_agent": user_agent,
                    }))
                    .as_warning(),
                )
                .await;
            return Err(AppError::unauthorized(
                "INVALID_CREDENTIALS",
                "Invalid email or password",
            ));
        };

        let check_now = BsonDateTime::now();
        if user.is_temporarily_locked(check_now) {
            verify_dummy_password(req.password).await?;
            self.audit_service
                .record(
                    AuditEvent::system(
                        "auth.login_failed",
                        "auth",
                        format!(
                            "Blocked login attempt for temporarily locked account '{}'",
                            user.email
                        ),
                    )
                    .with_actor(Some(user.id), Some(user.email.clone()))
                    .with_resource(user.id.to_hex(), user.email.clone())
                    .with_details(json!({
                        "reason": "account_temporarily_locked",
                        "ip_address": ip_address,
                        "user_agent": user_agent,
                    }))
                    .as_warning(),
                )
                .await;
            // Return generic 401 INVALID_CREDENTIALS (matching unknown-email responses) so
            // repeated failed login probes cannot enumerate registered email addresses.
            return Err(AppError::unauthorized(
                "INVALID_CREDENTIALS",
                "Invalid email or password",
            ));
        }

        let password_valid = verify_password(req.password, user.password_hash.clone()).await?;
        if !password_valid {
            let max_attempts = self.settings.app.max_failed_login_attempts;
            if max_attempts > 0 {
                let fail_now = BsonDateTime::now();
                let lockout_secs =
                    i64::try_from(self.settings.app.account_lockout_seconds).unwrap_or(900);
                let lockout_until = chrono_to_bson_dt(Utc::now() + Duration::seconds(lockout_secs));
                if let Ok(Some(after_fail)) = self
                    .user_repo
                    .record_failed_login(user.id, fail_now, max_attempts, lockout_until)
                    .await
                    && after_fail.failed_login_attempts >= max_attempts
                    && after_fail.is_temporarily_locked(fail_now)
                {
                    self.audit_service
                        .record(
                            AuditEvent::system(
                                "auth.account_locked",
                                "auth",
                                format!(
                                    "Temporarily locked account '{}' after {} consecutive failed sign-in attempts",
                                    user.email, after_fail.failed_login_attempts
                                ),
                            )
                            .with_actor(Some(user.id), Some(user.email.clone()))
                            .with_resource(user.id.to_hex(), user.email.clone())
                            .with_details(json!({
                                "failed_login_attempts": after_fail.failed_login_attempts,
                                "lockout_seconds": self.settings.app.account_lockout_seconds,
                                "ip_address": ip_address,
                                "user_agent": user_agent,
                            }))
                            .as_warning(),
                        )
                        .await;
                }
            }
            self.audit_service
                .record(
                    AuditEvent::system(
                        "auth.login_failed",
                        "auth",
                        format!("Failed login attempt for '{}'", user.email),
                    )
                    .with_actor(Some(user.id), Some(user.email.clone()))
                    .with_resource(user.id.to_hex(), user.email.clone())
                    .with_details(json!({
                        "reason": "invalid_credentials",
                        "ip_address": ip_address,
                        "user_agent": user_agent,
                    }))
                    .as_warning(),
                )
                .await;
            return Err(AppError::unauthorized(
                "INVALID_CREDENTIALS",
                "Invalid email or password",
            ));
        }

        ensure_account_can_authenticate(&user)?;

        // Atomic conditional $set prevents overwriting concurrent admin disables/demotions,
        // password/session revocations, or temporary lockouts that occurred while Argon2id ran.
        let now = BsonDateTime::now();
        let Some(updated) = self
            .user_repo
            .record_login(user.id, user.token_version, now)
            .await?
        else {
            self.audit_service
                .record(
                    AuditEvent::system(
                        "auth.login_failed",
                        "auth",
                        format!(
                            "Blocked login attempt for '{}' after concurrent account state change",
                            user.email
                        ),
                    )
                    .with_actor(Some(user.id), Some(user.email.clone()))
                    .with_resource(user.id.to_hex(), user.email.clone())
                    .with_details(json!({
                        "reason": "concurrent_account_state_change",
                        "ip_address": ip_address,
                        "user_agent": user_agent,
                    }))
                    .as_warning(),
                )
                .await;
            if let Some(latest) = self.user_repo.find_by_id(user.id).await? {
                if latest.is_temporarily_locked(now) {
                    return Err(AppError::unauthorized(
                        "INVALID_CREDENTIALS",
                        "Invalid email or password",
                    ));
                }
                ensure_account_can_authenticate(&latest)?;
            }
            return Err(AppError::unauthorized(
                "INVALID_CREDENTIALS",
                "Invalid email or password",
            ));
        };

        let family_id = Uuid::new_v4().to_string();
        let user_id = updated.id;
        let user_email = updated.email.clone();
        let session = self
            .issue_session(
                updated,
                family_id,
                transport,
                user_agent.clone(),
                ip_address.clone(),
            )
            .await?;

        self.audit_service
            .record(
                AuditEvent::system(
                    "auth.login",
                    "auth",
                    format!("User '{user_email}' signed in"),
                )
                .with_actor(Some(user_id), Some(user_email.clone()))
                .with_resource(user_id.to_hex(), user_email)
                .with_details(json!({
                    "transport": transport.as_str(),
                    "ip_address": ip_address,
                    "user_agent": user_agent,
                })),
            )
            .await;

        Ok(session)
    }

    pub async fn refresh(
        &self,
        raw_refresh_token: &str,
        presented_transport: RefreshTokenTransport,
        presented_csrf: Option<&str>,
        user_agent: Option<String>,
        ip_address: Option<String>,
    ) -> Result<AuthSession, AppError> {
        if raw_refresh_token.trim().is_empty() {
            return Err(AppError::unauthorized(
                "MISSING_REFRESH_TOKEN",
                "Refresh token is required",
            ));
        }

        let token_hash = sha256_hex(raw_refresh_token);
        let stored = self
            .refresh_token_repo
            .find_by_hash(&token_hash)
            .await?
            .ok_or_else(|| {
                AppError::unauthorized("INVALID_REFRESH_TOKEN", "Refresh token is invalid")
            })?;

        let now = BsonDateTime::now();

        // Reuse detection: a revoked refresh token presented again indicates theft/replay,
        // EXCEPT when the token was never rotated (`replaced_by_hash.is_none()`) and its bound
        // `token_version` has already been superseded by a legitimate session-wide revocation
        // (e.g., password/email/role change or admin disable) — returning `SESSION_REVOKED`
        // prevents an old device from clobbering a user's newly established session or emitting
        // a false-positive breach alert.
        if stored.is_revoked() {
            if stored.replaced_by_hash.is_none()
                && let Some(expected_tv) = stored.token_version
            {
                let user = self
                    .user_repo
                    .find_by_id(stored.user_id)
                    .await?
                    .ok_or_else(|| {
                        AppError::unauthorized(
                            "INVALID_SESSION",
                            "Account associated with token not found",
                        )
                    })?;
                if expected_tv != user.token_version {
                    return Err(AppError::unauthorized(
                        "SESSION_REVOKED",
                        "Authentication session has been revoked; please sign in again",
                    ));
                }
            }

            if !stored.is_expired(now) || stored.replaced_by_hash.is_some() {
                self.refresh_token_repo
                    .revoke_family(&stored.family_id)
                    .await?;
                if let Err(err) = self
                    .user_repo
                    .increment_token_version(stored.user_id, now)
                    .await
                {
                    warn!(
                        user_id = %stored.user_id,
                        error = %err,
                        "Failed to increment token_version during refresh token reuse remediation"
                    );
                }
                self.permission_cache.invalidate_user(stored.user_id).await;
                let user_email = self
                    .user_repo
                    .find_by_id(stored.user_id)
                    .await
                    .ok()
                    .flatten()
                    .map(|u| u.email);
                self.audit_service
                    .record(
                        AuditEvent::system(
                            "auth.refresh_token_reused",
                            "auth",
                            "Revoked refresh token reuse detected; token family and active sessions revoked",
                        )
                        .with_actor(Some(stored.user_id), user_email.clone())
                        .with_resource(
                            stored.user_id.to_hex(),
                            user_email.unwrap_or_else(|| stored.user_id.to_hex()),
                        )
                        .with_details(json!({
                            "family_id": stored.family_id,
                            "transport": stored.transport.as_str(),
                            "presented_transport": presented_transport.as_str(),
                            "ip_address": ip_address,
                        }))
                        .as_warning(),
                    )
                    .await;
                return Err(AppError::unauthorized(
                    "REFRESH_TOKEN_REUSED",
                    "Refresh token has already been used or revoked; session terminated",
                ));
            }

            return Err(AppError::unauthorized(
                "REFRESH_TOKEN_EXPIRED",
                "Refresh token has expired; please sign in again",
            ));
        }

        // Strict transport binding prevents cookie-issued sessions from being downgraded
        // to JSON body tokens (and prevents body tokens from being submitted via cookies).
        if stored.transport != presented_transport {
            let user_email = self
                .user_repo
                .find_by_id(stored.user_id)
                .await
                .ok()
                .flatten()
                .map(|u| u.email);
            self.audit_service
                .record(
                    AuditEvent::system(
                        "auth.refresh_token_transport_mismatch",
                        "auth",
                        "Refresh token presented over mismatched authentication transport",
                    )
                    .with_actor(Some(stored.user_id), user_email.clone())
                    .with_resource(
                        stored.user_id.to_hex(),
                        user_email.unwrap_or_else(|| stored.user_id.to_hex()),
                    )
                    .with_details(json!({
                        "family_id": stored.family_id,
                        "expected_transport": stored.transport.as_str(),
                        "presented_transport": presented_transport.as_str(),
                        "ip_address": ip_address,
                    }))
                    .as_warning(),
                )
                .await;
            return Err(AppError::unauthorized(
                "INVALID_REFRESH_TOKEN",
                "Refresh token is invalid for this authentication transport",
            ));
        }

        if stored.is_expired(now) {
            return Err(AppError::unauthorized(
                "REFRESH_TOKEN_EXPIRED",
                "Refresh token has expired; please sign in again",
            ));
        }

        // Session-bound CSRF verification: when the token record carries a csrf_token_hash,
        // verify the presented CSRF token matches it (defeating subdomain cookie-tossing fixation).
        if stored.transport == RefreshTokenTransport::Cookie
            && let Some(ref expected_csrf_hash) = stored.csrf_token_hash
        {
            let matches_bound_csrf = presented_csrf
                .map(sha256_hex)
                .is_some_and(|presented_hash| {
                    constant_time_eq(expected_csrf_hash, &presented_hash)
                });
            if !matches_bound_csrf {
                return Err(AppError::forbidden(
                    "CSRF_TOKEN_MISMATCH",
                    "CSRF validation failed",
                ));
            }
        }

        let user = self
            .user_repo
            .find_by_id(stored.user_id)
            .await?
            .ok_or_else(|| {
                AppError::unauthorized("INVALID_SESSION", "Account associated with token not found")
            })?;

        if let Some(expected_tv) = stored.token_version
            && expected_tv != user.token_version
        {
            self.refresh_token_repo
                .revoke_family(&stored.family_id)
                .await?;
            return Err(AppError::unauthorized(
                "SESSION_REVOKED",
                "Authentication session has been revoked; please sign in again",
            ));
        }

        if let Err(err) = ensure_account_can_authenticate(&user) {
            self.refresh_token_repo.revoke_all_for_user(user.id).await?;
            return Err(err);
        }

        let new_raw_token = generate_opaque_token(32);
        let new_token_hash = sha256_hex(&new_raw_token);
        let new_csrf_token =
            (stored.transport == RefreshTokenTransport::Cookie).then(|| generate_opaque_token(24));
        let new_csrf_hash = new_csrf_token.as_deref().map(sha256_hex);
        let refresh_expires = Utc::now() + Duration::seconds(self.settings.jwt.refresh_token_ttl);

        let replacement = RefreshToken {
            id: ObjectId::new(),
            user_id: user.id,
            token_hash: new_token_hash,
            family_id: stored.family_id.clone(),
            transport: stored.transport,
            csrf_token_hash: new_csrf_hash,
            token_version: Some(user.token_version),
            expires_at: chrono_to_bson_dt(refresh_expires),
            revoked_at: None,
            replaced_by_hash: None,
            user_agent,
            ip_address: ip_address.clone(),
            created_at: now,
        };

        let rotated = self
            .refresh_token_repo
            .rotate(&token_hash, &replacement)
            .await?;

        if !rotated {
            // Re-check whether the token was concurrently deleted by `/auth/logout`, concurrently
            // revoked by a password/email/role/status change (version bump without rotation),
            // or concurrently rotated/replayed. Only trigger global token-reuse remediation on
            // genuine replay/concurrent rotation.
            let Some(latest_token) = self.refresh_token_repo.find_by_hash(&token_hash).await?
            else {
                return Err(AppError::unauthorized(
                    "INVALID_REFRESH_TOKEN",
                    "Refresh token is invalid",
                ));
            };
            // If the token is still active (unrevoked and unreplaced), the rotation aborted due to
            // a transient conflict/failover rather than replay — never trigger false breach remediation.
            if !latest_token.is_revoked() && latest_token.replaced_by_hash.is_none() {
                return Err(AppError::service_unavailable(
                    "REFRESH_CONFLICT",
                    "Authentication refresh encountered a transient conflict; please retry",
                ));
            }
            if latest_token.replaced_by_hash.is_none()
                && let Some(expected_tv) = latest_token.token_version
            {
                let latest_user = self.user_repo.find_by_id(user.id).await?.ok_or_else(|| {
                    AppError::unauthorized(
                        "INVALID_SESSION",
                        "Account associated with token not found",
                    )
                })?;
                if expected_tv != latest_user.token_version {
                    return Err(AppError::unauthorized(
                        "SESSION_REVOKED",
                        "Authentication session has been revoked; please sign in again",
                    ));
                }
            }
            self.refresh_token_repo
                .revoke_family(&stored.family_id)
                .await?;
            if let Err(err) = self.user_repo.increment_token_version(user.id, now).await {
                warn!(
                    user_id = %user.id,
                    error = %err,
                    "Failed to increment token_version during concurrent refresh token reuse remediation"
                );
            }
            self.permission_cache.invalidate_user(user.id).await;
            self.audit_service
                .record(
                    AuditEvent::system(
                        "auth.refresh_token_reused",
                        "auth",
                        "Concurrent refresh token reuse detected; token family and active sessions revoked",
                    )
                    .with_actor(Some(user.id), Some(user.email.clone()))
                    .with_resource(user.id.to_hex(), user.email)
                    .with_details(json!({
                        "family_id": stored.family_id,
                        "transport": stored.transport.as_str(),
                        "ip_address": ip_address,
                    }))
                    .as_warning(),
                )
                .await;
            return Err(AppError::unauthorized(
                "REFRESH_TOKEN_REUSED",
                "Concurrent refresh token reuse detected; session terminated",
            ));
        }

        // Bound per-session storage growth under rapid refreshes while preserving recent reuse detection.
        // Never fail an already-committed rotation if best-effort pruning encounters a transient error.
        if let Err(err) = self
            .refresh_token_repo
            .prune_revoked_in_family(&stored.family_id, MAX_REVOKED_TOKENS_PER_FAMILY)
            .await
        {
            warn!(
                family_id = %stored.family_id,
                error = %err,
                "Best-effort revoked refresh token pruning failed after rotation"
            );
        }

        self.build_auth_session(
            user,
            &stored.family_id,
            new_raw_token,
            new_csrf_token,
            refresh_expires,
            stored.transport,
        )
        .await
    }

    pub async fn logout(
        &self,
        raw_refresh_token: Option<&str>,
        presented_transport: Option<RefreshTokenTransport>,
        presented_csrf: Option<&str>,
        access_token_jti: Option<(String, BsonDateTime)>,
    ) -> Result<(), AppError> {
        if let Some(raw) = raw_refresh_token
            && !raw.trim().is_empty()
        {
            let token_hash = sha256_hex(raw);
            if let Some(stored) = self.refresh_token_repo.find_by_hash(&token_hash).await? {
                // Verify session-bound CSRF before mutating state for cookie-transport logouts.
                if stored.transport == RefreshTokenTransport::Cookie
                    && presented_transport == Some(RefreshTokenTransport::Cookie)
                    && let Some(ref expected_csrf_hash) = stored.csrf_token_hash
                {
                    let matches_bound_csrf =
                        presented_csrf
                            .map(sha256_hex)
                            .is_some_and(|presented_hash| {
                                constant_time_eq(expected_csrf_hash, &presented_hash)
                            });
                    if !matches_bound_csrf {
                        return Err(AppError::forbidden(
                            "CSRF_TOKEN_MISMATCH",
                            "CSRF validation failed",
                        ));
                    }
                }

                let now = BsonDateTime::now();
                // Presenting an already-rotated (superseded) refresh token to /logout indicates
                // replay/theft and must trigger reuse remediation instead of silently deleting the
                // active family.
                if stored.replaced_by_hash.is_some() {
                    self.refresh_token_repo
                        .revoke_family(&stored.family_id)
                        .await?;
                    if let Err(err) = self
                        .user_repo
                        .increment_token_version(stored.user_id, now)
                        .await
                    {
                        warn!(
                            user_id = %stored.user_id,
                            error = %err,
                            "Failed to increment token_version during logout token reuse remediation"
                        );
                    }
                    self.permission_cache.invalidate_user(stored.user_id).await;
                    let user_email = self
                        .user_repo
                        .find_by_id(stored.user_id)
                        .await
                        .ok()
                        .flatten()
                        .map(|u| u.email);
                    self.audit_service
                        .record(
                            AuditEvent::system(
                                "auth.refresh_token_reused",
                                "auth",
                                "Revoked refresh token reuse detected on logout; token family and active sessions revoked",
                            )
                            .with_actor(Some(stored.user_id), user_email.clone())
                            .with_resource(
                                stored.user_id.to_hex(),
                                user_email.unwrap_or_else(|| stored.user_id.to_hex()),
                            )
                            .with_details(json!({
                                "family_id": stored.family_id,
                                "transport": stored.transport.as_str(),
                                "via": "logout",
                            }))
                            .as_warning(),
                        )
                        .await;
                    if let Some((jti, expires_at)) = access_token_jti {
                        self.refresh_token_repo
                            .revoke_access_token_jti(&jti, expires_at)
                            .await?;
                    }
                    return Ok(());
                }

                if let Some(expected_transport) = presented_transport
                    && stored.transport != expected_transport
                {
                    let user_email = self
                        .user_repo
                        .find_by_id(stored.user_id)
                        .await
                        .ok()
                        .flatten()
                        .map(|u| u.email);
                    self.audit_service
                        .record(
                            AuditEvent::system(
                                "auth.refresh_token_transport_mismatch",
                                "auth",
                                "Logout refresh token presented over mismatched authentication transport",
                            )
                            .with_actor(Some(stored.user_id), user_email.clone())
                            .with_resource(
                                stored.user_id.to_hex(),
                                user_email.unwrap_or_else(|| stored.user_id.to_hex()),
                            )
                            .with_details(json!({
                                "family_id": stored.family_id,
                                "expected_transport": stored.transport.as_str(),
                                "presented_transport": expected_transport.as_str(),
                            }))
                            .as_warning(),
                        )
                        .await;
                    // Still revoke any presented access token JTI even when the refresh token
                    // transport did not match.
                    if let Some((jti, expires_at)) = access_token_jti {
                        self.refresh_token_repo
                            .revoke_access_token_jti(&jti, expires_at)
                            .await?;
                    }
                    return Ok(());
                }

                // Revoke all non-expired access tokens bound to this session family (`sid`) even
                // when logout is called without an Authorization header or after earlier rotations.
                let sid_denylist_ttl = self
                    .jwt_service
                    .access_token_ttl_seconds()
                    .saturating_add(JWT_LEEWAY_SECONDS as i64)
                    .saturating_add(5);
                let sid_expires_at =
                    chrono_to_bson_dt(Utc::now() + Duration::seconds(sid_denylist_ttl));
                self.refresh_token_repo
                    .revoke_access_token_jti(&format!("sid:{}", stored.family_id), sid_expires_at)
                    .await?;

                if !stored.is_expired(now) {
                    self.refresh_token_repo
                        .delete_family(&stored.family_id)
                        .await?;
                    if !stored.is_revoked() {
                        let user_email = self
                            .user_repo
                            .find_by_id(stored.user_id)
                            .await
                            .ok()
                            .flatten()
                            .map(|u| u.email);
                        let label = user_email
                            .clone()
                            .unwrap_or_else(|| stored.user_id.to_hex());
                        self.audit_service
                            .record(
                                AuditEvent::system(
                                    "auth.logout",
                                    "auth",
                                    format!("User '{label}' signed out"),
                                )
                                .with_actor(Some(stored.user_id), user_email)
                                .with_resource(stored.user_id.to_hex(), label)
                                .with_details(json!({
                                    "transport": stored.transport.as_str(),
                                })),
                            )
                            .await;
                    }
                }
            }
        }

        if let Some((jti, expires_at)) = access_token_jti {
            self.refresh_token_repo
                .revoke_access_token_jti(&jti, expires_at)
                .await?;
        }
        Ok(())
    }

    pub async fn logout_all(&self, actor: &AuthenticatedUser) -> Result<(), AppError> {
        let now = BsonDateTime::now();
        // Bump token_version before deleting refresh tokens so any concurrent refresh
        // or login in flight immediately observes the revocation.
        let _ = self
            .user_repo
            .increment_token_version(actor.user_id, now)
            .await?;
        self.refresh_token_repo
            .delete_all_for_user(actor.user_id)
            .await?;
        self.permission_cache.invalidate_user(actor.user_id).await;

        self.audit_service
            .record(
                AuditEvent::by_actor(
                    actor,
                    "auth.logout_all",
                    "auth",
                    format!("User '{}' revoked all active sessions", actor.email),
                )
                .with_resource(actor.user_id.to_hex(), actor.email.clone()),
            )
            .await;

        Ok(())
    }

    pub async fn me(&self, actor: &AuthenticatedUser) -> Result<MeResponse, AppError> {
        let user = self
            .user_repo
            .find_by_id(actor.user_id)
            .await?
            .ok_or_else(|| AppError::not_found("USER_NOT_FOUND", "Authenticated user not found"))?;

        let (role_summaries, permissions) = self.load_roles_and_permissions(&user).await?;
        let user_response =
            UserResponse::from_user(user, role_summaries, Some(permissions.clone()));

        Ok(MeResponse {
            user: user_response,
            permissions,
        })
    }

    async fn issue_session(
        &self,
        user: User,
        family_id: String,
        transport: RefreshTokenTransport,
        user_agent: Option<String>,
        ip_address: Option<String>,
    ) -> Result<AuthSession, AppError> {
        let raw_refresh_token = generate_opaque_token(32);
        let token_hash = sha256_hex(&raw_refresh_token);
        let csrf_token =
            (transport == RefreshTokenTransport::Cookie).then(|| generate_opaque_token(24));
        let csrf_token_hash = csrf_token.as_deref().map(sha256_hex);
        let refresh_expires = Utc::now() + Duration::seconds(self.settings.jwt.refresh_token_ttl);

        let record = RefreshToken {
            id: ObjectId::new(),
            user_id: user.id,
            token_hash,
            family_id,
            transport,
            csrf_token_hash,
            token_version: Some(user.token_version),
            expires_at: chrono_to_bson_dt(refresh_expires),
            revoked_at: None,
            replaced_by_hash: None,
            user_agent,
            ip_address,
            created_at: BsonDateTime::now(),
        };

        self.refresh_token_repo.create(&record).await?;
        self.build_auth_session(
            user,
            &record.family_id,
            raw_refresh_token,
            csrf_token,
            refresh_expires,
            transport,
        )
        .await
    }

    async fn build_auth_session(
        &self,
        user: User,
        family_id: &str,
        raw_refresh_token: String,
        csrf_token: Option<String>,
        refresh_expires_at: DateTime<Utc>,
        transport: RefreshTokenTransport,
    ) -> Result<AuthSession, AppError> {
        let (access_token, expires_at) = self.jwt_service.generate_access_token_for_session(
            user.id,
            user.token_version,
            family_id,
        )?;
        let (role_summaries, permissions) = self.load_roles_and_permissions(&user).await?;
        let user_response =
            UserResponse::from_user(user, role_summaries, Some(permissions.clone()));

        match transport {
            RefreshTokenTransport::Cookie => {
                let csrf_token = csrf_token.unwrap_or_else(|| generate_opaque_token(24));
                let response = AuthTokenResponse {
                    access_token,
                    token_type: "Bearer".to_string(),
                    expires_in: self.jwt_service.access_token_ttl_seconds(),
                    expires_at,
                    refresh_token: None,
                    refresh_expires_in: None,
                    refresh_expires_at: None,
                    csrf_token: Some(csrf_token.clone()),
                    user: user_response,
                    permissions,
                    organisation: None,
                };

                Ok(AuthSession {
                    response,
                    transport,
                    raw_refresh_token: Some(raw_refresh_token),
                    csrf_token: Some(csrf_token),
                })
            }
            RefreshTokenTransport::Body => {
                let response = AuthTokenResponse {
                    access_token,
                    token_type: "Bearer".to_string(),
                    expires_in: self.jwt_service.access_token_ttl_seconds(),
                    expires_at,
                    refresh_token: Some(raw_refresh_token),
                    refresh_expires_in: Some(self.settings.jwt.refresh_token_ttl),
                    refresh_expires_at: Some(refresh_expires_at),
                    csrf_token: None,
                    user: user_response,
                    permissions,
                    organisation: None,
                };

                Ok(AuthSession {
                    response,
                    transport,
                    raw_refresh_token: None,
                    csrf_token: None,
                })
            }
        }
    }

    async fn load_roles_and_permissions(
        &self,
        user: &User,
    ) -> Result<(Vec<RoleSummary>, Vec<String>), AppError> {
        let roles = self.role_repo.find_by_ids(&user.roles).await?;
        let role_summaries: Vec<RoleSummary> = roles.iter().map(RoleSummary::from).collect();
        let resolved = self
            .permission_cache
            .resolve_user_access(user.id, &user.roles, &self.role_repo, &self.permission_repo)
            .await?;

        let mut permissions: Vec<String> = resolved.permissions.into_iter().collect();
        permissions.sort();
        Ok((role_summaries, permissions))
    }
}

fn ensure_account_can_authenticate(user: &User) -> Result<(), AppError> {
    match user.status {
        AccountStatus::Active => Ok(()),
        AccountStatus::Disabled => Err(AppError::forbidden(
            "ACCOUNT_DISABLED",
            "This account has been disabled by an administrator",
        )),
        AccountStatus::Locked => Err(AppError::forbidden(
            "ACCOUNT_LOCKED",
            "This account is currently locked",
        )),
        AccountStatus::PendingVerification => Err(AppError::forbidden(
            "EMAIL_NOT_VERIFIED",
            "Email verification is required before signing in",
        )),
    }
}
