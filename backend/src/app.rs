use std::sync::Arc;

use actix_cors::Cors;
use actix_web::{http::header, web};
use zeroize::Zeroize;

use crate::{
    common::errors::AppError,
    config::Settings,
    database::{
        mongodb::{DistributedMutex, MongoDb},
        seed::seed_system_rbac,
    },
    middleware::{PermissionCache, ProxyTrustConfig, RateLimitMiddleware},
    repository::{
        audit::audit_log_repository::{AuditLogRepository, MongoAuditLogRepository},
        auth::refresh_token_repository::{MongoRefreshTokenRepository, RefreshTokenRepository},
        organisation::organisation_repository::{
            MongoOrganisationRepository, OrganisationRepository,
        },
        permission::permission_repository::{MongoPermissionRepository, PermissionRepository},
        role::role_repository::{MongoRoleRepository, RoleRepository},
        user::user_repository::{MongoUserRepository, UserRepository},
    },
    routes::configure_routes,
    security::{jwt::JwtService, keys::JwtKeyPair},
    services::{
        audit::AuditService, auth::AuthService, dashboard::DashboardService,
        organisations::OrganisationService, permissions::PermissionService,
        profile::ProfileService, roles::RoleService, users::UserService,
    },
};

#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<Settings>,
    pub proxy_trust: ProxyTrustConfig,
    pub mongodb: Option<MongoDb>,
    pub jwt_service: Arc<JwtService>,
    pub permission_cache: PermissionCache,
    pub auth_limiter: RateLimitMiddleware,
    pub profile_limiter: RateLimitMiddleware,
    pub org_invite_limiter: RateLimitMiddleware,
    pub api_limiter: RateLimitMiddleware,
    pub user_repo: Arc<dyn UserRepository>,
    pub role_repo: Arc<dyn RoleRepository>,
    pub permission_repo: Arc<dyn PermissionRepository>,
    pub refresh_token_repo: Arc<dyn RefreshTokenRepository>,
    pub organisation_repo: Arc<dyn OrganisationRepository>,
    pub audit_repo: Arc<dyn AuditLogRepository>,
    pub audit_service: AuditService,
    pub auth_service: AuthService,
    pub user_service: UserService,
    pub role_service: RoleService,
    pub permission_service: PermissionService,
    pub organisation_service: OrganisationService,
    pub profile_service: ProfileService,
    pub dashboard_service: DashboardService,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn from_repositories(
        settings: Arc<Settings>,
        mongodb: Option<MongoDb>,
        jwt_service: Arc<JwtService>,
        user_repo: Arc<dyn UserRepository>,
        role_repo: Arc<dyn RoleRepository>,
        permission_repo: Arc<dyn PermissionRepository>,
        refresh_token_repo: Arc<dyn RefreshTokenRepository>,
        organisation_repo: Arc<dyn OrganisationRepository>,
        audit_repo: Arc<dyn AuditLogRepository>,
    ) -> Self {
        let permission_cache = match mongodb.as_ref() {
            Some(db) => PermissionCache::with_mongodb(
                settings.app.permission_cache_ttl_seconds,
                &db.database,
            ),
            None => PermissionCache::new(settings.app.permission_cache_ttl_seconds),
        };
        let proxy_trust = ProxyTrustConfig::from_settings(&settings.rate_limit);
        let auth_limiter = RateLimitMiddleware::per_minute(
            settings.rate_limit.enabled,
            settings.rate_limit.auth_requests_per_minute,
            proxy_trust.clone(),
        );
        let profile_limiter = RateLimitMiddleware::per_minute(
            settings.rate_limit.enabled,
            settings.rate_limit.auth_requests_per_minute,
            proxy_trust.clone(),
        );
        let org_invite_limiter = RateLimitMiddleware::per_minute(
            settings.rate_limit.enabled,
            settings.rate_limit.auth_requests_per_minute,
            proxy_trust.clone(),
        );
        let api_limiter = RateLimitMiddleware::per_minute(
            settings.rate_limit.enabled,
            settings.rate_limit.api_requests_per_minute,
            proxy_trust.clone(),
        );
        let audit_service = AuditService::new(Arc::clone(&audit_repo));

        let auth_service = AuthService::new(
            Arc::clone(&settings),
            Arc::clone(&jwt_service),
            Arc::clone(&user_repo),
            Arc::clone(&role_repo),
            Arc::clone(&permission_repo),
            Arc::clone(&refresh_token_repo),
            Arc::clone(&organisation_repo),
            permission_cache.clone(),
            audit_service.clone(),
        );

        let super_admin_lock = match mongodb.as_ref() {
            Some(db) => DistributedMutex::with_mongodb("super_admin_mutation", &db.database),
            None => DistributedMutex::in_process("super_admin_mutation"),
        };
        let org_owner_delete_lock = match mongodb.as_ref() {
            Some(db) => DistributedMutex::with_mongodb("org_owner_account_delete", &db.database),
            None => DistributedMutex::in_process("org_owner_account_delete"),
        };

        let user_service = UserService::new(
            Arc::clone(&user_repo),
            Arc::clone(&role_repo),
            Arc::clone(&permission_repo),
            Arc::clone(&refresh_token_repo),
            Arc::clone(&organisation_repo),
            permission_cache.clone(),
            audit_service.clone(),
            settings.app.require_email_verification,
        )
        .with_super_admin_lock(super_admin_lock.clone())
        .with_org_owner_delete_lock(org_owner_delete_lock.clone());

        let role_service = RoleService::new(
            Arc::clone(&role_repo),
            Arc::clone(&permission_repo),
            Arc::clone(&user_repo),
            permission_cache.clone(),
            audit_service.clone(),
        );

        let permission_service = PermissionService::new(
            Arc::clone(&permission_repo),
            Arc::clone(&role_repo),
            permission_cache.clone(),
            audit_service.clone(),
        );

        let organisation_service = OrganisationService::new(
            Arc::clone(&organisation_repo),
            Arc::clone(&user_repo),
            audit_service.clone(),
        );

        let profile_service = ProfileService::new(
            Arc::clone(&settings),
            Arc::clone(&user_repo),
            Arc::clone(&role_repo),
            Arc::clone(&permission_repo),
            Arc::clone(&refresh_token_repo),
            Arc::clone(&organisation_repo),
            permission_cache.clone(),
            audit_service.clone(),
        )
        .with_super_admin_lock(super_admin_lock)
        .with_org_owner_delete_lock(org_owner_delete_lock);

        let dashboard_service = DashboardService::new(
            Arc::clone(&user_repo),
            Arc::clone(&role_repo),
            Arc::clone(&permission_repo),
            Arc::clone(&refresh_token_repo),
            Arc::clone(&organisation_repo),
            Arc::clone(&audit_repo),
        );

        Self {
            settings,
            proxy_trust,
            mongodb,
            jwt_service,
            permission_cache,
            auth_limiter,
            profile_limiter,
            org_invite_limiter,
            api_limiter,
            user_repo,
            role_repo,
            permission_repo,
            refresh_token_repo,
            organisation_repo,
            audit_repo,
            audit_service,
            auth_service,
            user_service,
            role_service,
            permission_service,
            organisation_service,
            profile_service,
            dashboard_service,
        }
    }

    pub async fn from_mongodb(mut settings: Settings) -> Result<Self, AppError> {
        let mongo_result = MongoDb::connect(
            &settings.mongodb,
            settings.app.audit_log_retention_days,
            settings.jwt.revoked_token_retention_seconds,
        )
        .await;
        // Zeroize MongoDB URI (which may contain credentials) regardless of connect outcome.
        settings.mongodb.uri.zeroize();
        let mongo = mongo_result?;
        let keys = JwtKeyPair::from_settings(&settings)?;
        let jwt_service = Arc::new(JwtService::new(keys, &settings.jwt));

        let user_repo: Arc<dyn UserRepository> =
            Arc::new(MongoUserRepository::new(&mongo.database));
        let role_repo: Arc<dyn RoleRepository> =
            Arc::new(MongoRoleRepository::new(&mongo.database));
        let permission_repo: Arc<dyn PermissionRepository> =
            Arc::new(MongoPermissionRepository::new(&mongo.database));
        let refresh_token_repo: Arc<dyn RefreshTokenRepository> =
            Arc::new(MongoRefreshTokenRepository::new(
                mongo.client.clone(),
                &mongo.database,
                mongo.supports_transactions,
            ));
        let organisation_repo: Arc<dyn OrganisationRepository> =
            Arc::new(MongoOrganisationRepository::new(&mongo.database));
        let audit_repo: Arc<dyn AuditLogRepository> =
            Arc::new(MongoAuditLogRepository::new(&mongo.database));

        let seed_result = seed_system_rbac(
            &permission_repo,
            &role_repo,
            &user_repo,
            &settings.bootstrap,
        )
        .await;

        // Zeroize bootstrap password in memory even if startup seeding fails.
        settings.bootstrap.super_admin_password.zeroize();
        seed_result?;
        let settings = Arc::new(settings);

        Ok(Self::from_repositories(
            settings,
            Some(mongo),
            jwt_service,
            user_repo,
            role_repo,
            permission_repo,
            refresh_token_repo,
            organisation_repo,
            audit_repo,
        ))
    }
}

pub fn build_cors(settings: &Settings) -> Cors {
    let mut allowed_headers = vec![
        header::AUTHORIZATION,
        header::CONTENT_TYPE,
        header::ACCEPT,
        header::HeaderName::from_static("x-csrf-token"),
        header::HeaderName::from_static("x-request-id"),
    ];
    if settings.app.allow_body_refresh_tokens
        && (!settings.server.allowed_body_token_origins.is_empty()
            || !settings.app.reject_browser_origin_for_body_tokens)
    {
        allowed_headers.push(header::HeaderName::from_static("x-auth-transport"));
    }

    let mut cors = Cors::default()
        .allowed_methods(vec!["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
        .allowed_headers(allowed_headers)
        .expose_headers(vec![header::HeaderName::from_static("x-request-id")])
        .supports_credentials()
        .max_age(3600);

    let mut seen = std::collections::HashSet::new();
    for origin in &settings.server.allowed_origins {
        let trimmed = origin.trim().trim_end_matches('/');
        if !trimmed.is_empty() && seen.insert(trimmed.to_ascii_lowercase()) {
            cors = cors.allowed_origin(trimmed);
        }
    }
    if settings.app.allow_body_refresh_tokens {
        for origin in &settings.server.allowed_body_token_origins {
            let trimmed = origin.trim().trim_end_matches('/');
            if !trimmed.is_empty() && seen.insert(trimmed.to_ascii_lowercase()) {
                cors = cors.allowed_origin(trimmed);
            }
        }
    }

    cors
}

pub fn configure_app_services(cfg: &mut web::ServiceConfig, state: web::Data<AppState>) {
    let settings = Arc::clone(&state.settings);
    let proxy_trust = ProxyTrustConfig::from_settings(&settings.rate_limit);
    let auth_limiter = state.auth_limiter.with_config(
        settings.rate_limit.enabled,
        settings.rate_limit.auth_requests_per_minute,
        proxy_trust.clone(),
    );
    let profile_limiter = state.profile_limiter.with_config(
        settings.rate_limit.enabled,
        settings.rate_limit.auth_requests_per_minute,
        proxy_trust.clone(),
    );
    let org_invite_limiter = state.org_invite_limiter.with_config(
        settings.rate_limit.enabled,
        settings.rate_limit.auth_requests_per_minute,
        proxy_trust.clone(),
    );
    let api_limiter = state.api_limiter.with_config(
        settings.rate_limit.enabled,
        settings.rate_limit.api_requests_per_minute,
        proxy_trust.clone(),
    );
    let mut synced_state = (**state).clone();
    synced_state.proxy_trust = proxy_trust;
    let state = web::Data::new(synced_state);

    cfg.app_data(state)
        .app_data(
            web::JsonConfig::default()
                .limit(65_536)
                .error_handler(|_err, _req| {
                    AppError::bad_request(
                        "INVALID_JSON_PAYLOAD",
                        "Invalid or malformed JSON request body",
                    )
                    .into()
                }),
        )
        .app_data(web::QueryConfig::default().error_handler(|_err, _req| {
            AppError::bad_request("INVALID_QUERY_PARAMETERS", "Invalid query parameters").into()
        }))
        .configure(|sc| {
            configure_routes(
                sc,
                &settings,
                auth_limiter,
                profile_limiter,
                org_invite_limiter,
                api_limiter,
            )
        });
}
