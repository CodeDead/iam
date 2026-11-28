use std::{env, fmt, fs};

use config::{Config, File};
use serde::Deserialize;

use crate::{common::errors::AppError, middleware::rate_limit::Cidr};

#[derive(Debug, Clone, Deserialize)]
pub struct AppSettings {
    pub environment: String,
    pub require_email_verification: bool,
    pub permission_cache_ttl_seconds: u64,
    #[serde(default)]
    pub enable_swagger_ui: Option<bool>,
    #[serde(default = "default_audit_log_retention_days")]
    pub audit_log_retention_days: u64,
    #[serde(default = "default_true")]
    pub allow_body_refresh_tokens: bool,
    #[serde(default = "default_true")]
    pub reject_browser_origin_for_body_tokens: bool,
    #[serde(default = "default_argon2_max_concurrency")]
    pub argon2_max_concurrency: usize,
    #[serde(default = "default_max_failed_login_attempts")]
    pub max_failed_login_attempts: u32,
    #[serde(default = "default_account_lockout_seconds")]
    pub account_lockout_seconds: u64,
}

fn default_audit_log_retention_days() -> u64 {
    90
}

fn default_true() -> bool {
    true
}

fn default_argon2_max_concurrency() -> usize {
    8
}

fn default_max_failed_login_attempts() -> u32 {
    5
}

fn default_account_lockout_seconds() -> u64 {
    900
}

fn default_trusted_proxy_cidrs() -> Vec<String> {
    vec![
        "127.0.0.1/32".to_string(),
        "::1/128".to_string(),
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
        "fc00::/7".to_string(),
    ]
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerSettings {
    pub host: String,
    pub port: u16,
    pub frontend_url: String,
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub allowed_body_token_origins: Vec<String>,
}

#[derive(Clone, Deserialize)]
pub struct MongoDbSettings {
    pub uri: String,
    pub database: String,
    pub max_pool_size: u32,
    pub min_pool_size: u32,
}

impl fmt::Debug for MongoDbSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MongoDbSettings")
            .field("uri", &"[REDACTED]")
            .field("database", &self.database)
            .field("max_pool_size", &self.max_pool_size)
            .field("min_pool_size", &self.min_pool_size)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwtSettings {
    pub issuer: String,
    pub audience: String,
    pub access_token_ttl: i64,
    pub refresh_token_ttl: i64,
    #[serde(default = "default_revoked_token_retention_seconds")]
    pub revoked_token_retention_seconds: u64,
    pub private_key_path: String,
    pub public_key_path: String,
}

fn default_revoked_token_retention_seconds() -> u64 {
    3_600
}

#[derive(Debug, Clone, Deserialize)]
pub struct CookieSettings {
    pub refresh_cookie_name: String,
    pub csrf_cookie_name: String,
    pub secure: bool,
    pub same_site: String,
    pub domain: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RateLimitSettings {
    pub enabled: bool,
    pub auth_requests_per_minute: u32,
    pub api_requests_per_minute: u32,
    #[serde(default)]
    pub trust_proxy_headers: bool,
    #[serde(default)]
    pub trust_cf_connecting_ip: bool,
    #[serde(default = "default_trusted_proxy_cidrs")]
    pub trusted_proxy_cidrs: Vec<String>,
}

#[derive(Clone, Deserialize)]
pub struct BootstrapSettings {
    pub super_admin_email: String,
    pub super_admin_password: String,
    pub super_admin_first_name: String,
    pub super_admin_last_name: String,
}

impl fmt::Debug for BootstrapSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapSettings")
            .field("super_admin_email", &self.super_admin_email)
            .field(
                "super_admin_password",
                &if self.super_admin_password.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("super_admin_first_name", &self.super_admin_first_name)
            .field("super_admin_last_name", &self.super_admin_last_name)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    pub app: AppSettings,
    pub server: ServerSettings,
    pub mongodb: MongoDbSettings,
    pub jwt: JwtSettings,
    pub cookie: CookieSettings,
    pub rate_limit: RateLimitSettings,
    pub bootstrap: BootstrapSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            app: AppSettings {
                environment: "development".to_string(),
                require_email_verification: false,
                permission_cache_ttl_seconds: 30,
                enable_swagger_ui: None,
                audit_log_retention_days: default_audit_log_retention_days(),
                allow_body_refresh_tokens: true,
                reject_browser_origin_for_body_tokens: true,
                argon2_max_concurrency: default_argon2_max_concurrency(),
                max_failed_login_attempts: default_max_failed_login_attempts(),
                account_lockout_seconds: default_account_lockout_seconds(),
            },
            server: ServerSettings {
                host: "127.0.0.1".to_string(),
                port: 8080,
                frontend_url: "http://localhost:5173".to_string(),
                allowed_origins: vec!["http://localhost:5173".to_string()],
                allowed_body_token_origins: Vec::new(),
            },
            mongodb: MongoDbSettings {
                uri: "mongodb://localhost:27017".to_string(),
                database: "user_management".to_string(),
                max_pool_size: 50,
                min_pool_size: 5,
            },
            jwt: JwtSettings {
                issuer: "user-management-api".to_string(),
                audience: "user-management-client".to_string(),
                access_token_ttl: 900,
                refresh_token_ttl: 604_800,
                revoked_token_retention_seconds: default_revoked_token_retention_seconds(),
                private_key_path: String::new(),
                public_key_path: String::new(),
            },
            cookie: CookieSettings {
                refresh_cookie_name: "refresh_token".to_string(),
                csrf_cookie_name: "csrf_token".to_string(),
                secure: false,
                same_site: "Lax".to_string(),
                domain: String::new(),
            },
            rate_limit: RateLimitSettings {
                enabled: true,
                auth_requests_per_minute: 30,
                api_requests_per_minute: 300,
                trust_proxy_headers: false,
                trust_cf_connecting_ip: false,
                trusted_proxy_cidrs: default_trusted_proxy_cidrs(),
            },
            bootstrap: BootstrapSettings {
                super_admin_email: "admin@example.com".to_string(),
                super_admin_password: String::new(),
                super_admin_first_name: "System".to_string(),
                super_admin_last_name: "Administrator".to_string(),
            },
        }
    }
}

impl Settings {
    pub fn load() -> Result<Self, AppError> {
        let _ = dotenvy::dotenv();

        let builder = Config::builder()
            .add_source(File::with_name("config/default").required(false))
            .add_source(File::with_name("config/local").required(false));

        let has_config_files = std::path::Path::new("config/default.toml").exists()
            || std::path::Path::new("config/local.toml").exists();

        let mut settings: Self = if has_config_files {
            let built = builder
                .build()
                .map_err(|e| AppError::Internal(format!("Failed to load configuration: {e}")))?;
            built.try_deserialize().map_err(|e| {
                AppError::Internal(format!("Failed to deserialize configuration: {e}"))
            })?
        } else {
            Self::default()
        };

        apply_env_overrides(&mut settings)?;
        settings.validate_security()?;
        Ok(settings)
    }

    pub fn is_production(&self) -> bool {
        let env = self.app.environment.trim();
        !env.eq_ignore_ascii_case("development")
            && !env.eq_ignore_ascii_case("dev")
            && !env.eq_ignore_ascii_case("test")
    }

    pub fn is_swagger_enabled(&self) -> bool {
        self.app.enable_swagger_ui.unwrap_or(!self.is_production())
    }

    pub fn validate_security(&self) -> Result<(), AppError> {
        if self.mongodb.database.trim().is_empty() {
            return Err(AppError::Internal(
                "MONGODB_DATABASE must not be empty".to_string(),
            ));
        }

        if self.jwt.access_token_ttl <= 0 || self.jwt.refresh_token_ttl <= 0 {
            return Err(AppError::Internal(
                "JWT token TTL values must be positive".to_string(),
            ));
        }

        if !(1..=64).contains(&self.app.argon2_max_concurrency) {
            return Err(AppError::Internal(
                "ARGON2_MAX_CONCURRENCY must be between 1 and 64".to_string(),
            ));
        }

        if self.app.max_failed_login_attempts > 0 && self.app.account_lockout_seconds == 0 {
            return Err(AppError::Internal(
                "AUTH_ACCOUNT_LOCKOUT_SECONDS must be positive when AUTH_MAX_FAILED_LOGIN_ATTEMPTS > 0"
                    .to_string(),
            ));
        }

        let is_forbidden_origin_str = |origin: &str| {
            let normalized = origin.trim().trim_end_matches('/');
            normalized == "*" || normalized.eq_ignore_ascii_case("null")
        };

        let has_forbidden_origin =
            |origins: &[String]| origins.iter().any(|o| is_forbidden_origin_str(o));

        if is_forbidden_origin_str(&self.server.frontend_url)
            || has_forbidden_origin(&self.server.allowed_origins)
            || has_forbidden_origin(&self.server.allowed_body_token_origins)
        {
            return Err(AppError::Internal(
                "Wildcard '*' and 'null' CORS origins are forbidden with credentialed requests"
                    .to_string(),
            ));
        }

        let normalized_same_site = self.cookie.same_site.trim().to_ascii_lowercase();
        if !matches!(normalized_same_site.as_str(), "lax" | "strict" | "none") {
            return Err(AppError::Internal(format!(
                "COOKIE_SAME_SITE must be one of Lax, Strict, or None (got '{}')",
                self.cookie.same_site
            )));
        }
        if normalized_same_site == "none" && !self.cookie.secure {
            return Err(AppError::Internal(
                "COOKIE_SECURE must be true when COOKIE_SAME_SITE=None".to_string(),
            ));
        }

        for raw_cidr in &self.rate_limit.trusted_proxy_cidrs {
            Cidr::parse(raw_cidr).map_err(|e| {
                AppError::Internal(format!("Invalid TRUSTED_PROXY_CIDRS entry: {e}"))
            })?;
        }

        if self.is_production() {
            if self.jwt.private_key_path.trim().is_empty()
                || self.jwt.public_key_path.trim().is_empty()
            {
                return Err(AppError::Internal(
                    "JWT_PRIVATE_KEY_PATH and JWT_PUBLIC_KEY_PATH must be configured in production"
                        .to_string(),
                ));
            }
            if !self.cookie.secure {
                return Err(AppError::Internal(
                    "COOKIE_SECURE must be true in production".to_string(),
                ));
            }
            if self
                .server
                .frontend_url
                .trim()
                .to_ascii_lowercase()
                .starts_with("http://")
            {
                return Err(AppError::Internal(format!(
                    "Insecure HTTP origin '{}' is forbidden in FRONTEND_URL in production",
                    self.server.frontend_url
                )));
            }
            for origin in &self.server.allowed_origins {
                let normalized = origin.trim().to_ascii_lowercase();
                if normalized.starts_with("http://") {
                    return Err(AppError::Internal(format!(
                        "Insecure HTTP origin '{}' is forbidden in ALLOWED_ORIGINS in production",
                        origin
                    )));
                }
            }
            for origin in &self.server.allowed_body_token_origins {
                let normalized = origin.trim().trim_end_matches('/').to_ascii_lowercase();
                if normalized.starts_with("http://")
                    && !is_allowed_local_webview_http_origin(&normalized)
                {
                    return Err(AppError::Internal(format!(
                        "Insecure HTTP origin '{}' is forbidden in ALLOWED_BODY_TOKEN_ORIGINS in production (only https://, custom WebView schemes, or loopback WebView origins like http://tauri.localhost are permitted)",
                        origin
                    )));
                }
            }
        }

        Ok(())
    }
}

fn is_allowed_local_webview_http_origin(normalized: &str) -> bool {
    let Some(host_port) = normalized.strip_prefix("http://") else {
        return false;
    };
    let host = host_port.split(':').next().unwrap_or_default();
    matches!(host, "tauri.localhost" | "localhost" | "127.0.0.1")
}

fn parse_bool_env(name: &str, val: &str) -> Result<Option<bool>, AppError> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(Some(true)),
        "false" | "0" | "no" => Ok(Some(false)),
        _ => Err(AppError::Internal(format!(
            "Invalid boolean value '{val}' for environment variable {name}"
        ))),
    }
}

fn parse_num_env<T: std::str::FromStr>(name: &str, val: &str) -> Result<Option<T>, AppError> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed.parse::<T>().map(Some).map_err(|_| {
        AppError::Internal(format!(
            "Invalid numeric value '{val}' for environment variable {name}"
        ))
    })
}

fn read_secret_env(var_name: &str, file_var_name: &str) -> Result<Option<String>, AppError> {
    if let Ok(path) = env::var(file_var_name) {
        let trimmed_path = path.trim();
        if !trimmed_path.is_empty() {
            let content = fs::read_to_string(trimmed_path).map_err(|err| {
                AppError::Internal(format!(
                    "Failed to read secret file configured in {file_var_name} at '{trimmed_path}': {err}"
                ))
            })?;
            return Ok(Some(
                content.trim_end_matches(&['\r', '\n'][..]).to_string(),
            ));
        }
    }
    Ok(env::var(var_name).ok())
}

fn apply_env_overrides(settings: &mut Settings) -> Result<(), AppError> {
    if let Ok(val) = env::var("APP_ENV") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            settings.app.environment = trimmed.to_string();
        }
    }
    if let Ok(val) = env::var("REQUIRE_EMAIL_VERIFICATION")
        && let Some(parsed) = parse_bool_env("REQUIRE_EMAIL_VERIFICATION", &val)?
    {
        settings.app.require_email_verification = parsed;
    }
    if let Ok(val) = env::var("PERMISSION_CACHE_TTL_SECONDS")
        && let Some(parsed) = parse_num_env::<u64>("PERMISSION_CACHE_TTL_SECONDS", &val)?
    {
        settings.app.permission_cache_ttl_seconds = parsed;
    }
    if let Ok(val) = env::var("ENABLE_SWAGGER_UI")
        && let Some(parsed) = parse_bool_env("ENABLE_SWAGGER_UI", &val)?
    {
        settings.app.enable_swagger_ui = Some(parsed);
    }
    if let Ok(val) = env::var("AUDIT_LOG_RETENTION_DAYS")
        && let Some(parsed) = parse_num_env::<u64>("AUDIT_LOG_RETENTION_DAYS", &val)?
    {
        settings.app.audit_log_retention_days = parsed;
    }
    if let Ok(val) = env::var("ALLOW_BODY_REFRESH_TOKENS")
        && let Some(parsed) = parse_bool_env("ALLOW_BODY_REFRESH_TOKENS", &val)?
    {
        settings.app.allow_body_refresh_tokens = parsed;
    }
    if let Ok(val) = env::var("REJECT_BROWSER_ORIGIN_FOR_BODY_TOKENS")
        && let Some(parsed) = parse_bool_env("REJECT_BROWSER_ORIGIN_FOR_BODY_TOKENS", &val)?
    {
        settings.app.reject_browser_origin_for_body_tokens = parsed;
    }
    if let Ok(val) = env::var("ARGON2_MAX_CONCURRENCY")
        && let Some(parsed) = parse_num_env::<usize>("ARGON2_MAX_CONCURRENCY", &val)?
    {
        settings.app.argon2_max_concurrency = parsed;
    }
    if let Ok(val) = env::var("AUTH_MAX_FAILED_LOGIN_ATTEMPTS")
        && let Some(parsed) = parse_num_env::<u32>("AUTH_MAX_FAILED_LOGIN_ATTEMPTS", &val)?
    {
        settings.app.max_failed_login_attempts = parsed;
    }
    if let Ok(val) = env::var("AUTH_ACCOUNT_LOCKOUT_SECONDS")
        && let Some(parsed) = parse_num_env::<u64>("AUTH_ACCOUNT_LOCKOUT_SECONDS", &val)?
    {
        settings.app.account_lockout_seconds = parsed;
    }

    if let Ok(val) = env::var("SERVER_HOST") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            settings.server.host = trimmed.to_string();
        }
    }
    if let Ok(val) = env::var("SERVER_PORT")
        && let Some(parsed) = parse_num_env::<u16>("SERVER_PORT", &val)?
    {
        settings.server.port = parsed;
    }
    if let Ok(val) = env::var("FRONTEND_URL") {
        let trimmed = val.trim().trim_end_matches('/').to_string();
        if !trimmed.is_empty() {
            settings.server.frontend_url = trimmed.clone();
            settings.server.allowed_origins = vec![trimmed];
        }
    }
    if let Ok(val) = env::var("ALLOWED_ORIGINS") {
        let origins: Vec<String> = val
            .split(',')
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !origins.is_empty() {
            settings.server.allowed_origins = origins;
        }
    }
    if let Ok(val) = env::var("ALLOWED_BODY_TOKEN_ORIGINS") {
        settings.server.allowed_body_token_origins = val
            .split(',')
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }

    if let Some(val) = read_secret_env("MONGODB_URI", "MONGODB_URI_FILE")? {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            settings.mongodb.uri = trimmed.to_string();
        }
    }
    if let Ok(val) = env::var("MONGODB_DATABASE") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            settings.mongodb.database = trimmed.to_string();
        }
    }
    if let Ok(val) = env::var("MONGODB_MAX_POOL_SIZE")
        && let Some(parsed) = parse_num_env::<u32>("MONGODB_MAX_POOL_SIZE", &val)?
    {
        settings.mongodb.max_pool_size = parsed;
    }
    if let Ok(val) = env::var("MONGODB_MIN_POOL_SIZE")
        && let Some(parsed) = parse_num_env::<u32>("MONGODB_MIN_POOL_SIZE", &val)?
    {
        settings.mongodb.min_pool_size = parsed;
    }

    if let Ok(val) = env::var("JWT_ISSUER") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            settings.jwt.issuer = trimmed.to_string();
        }
    }
    if let Ok(val) = env::var("JWT_AUDIENCE") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            settings.jwt.audience = trimmed.to_string();
        }
    }
    if let Ok(val) = env::var("JWT_ACCESS_TOKEN_TTL")
        && let Some(parsed) = parse_num_env::<i64>("JWT_ACCESS_TOKEN_TTL", &val)?
    {
        settings.jwt.access_token_ttl = parsed;
    }
    if let Ok(val) = env::var("JWT_REFRESH_TOKEN_TTL")
        && let Some(parsed) = parse_num_env::<i64>("JWT_REFRESH_TOKEN_TTL", &val)?
    {
        settings.jwt.refresh_token_ttl = parsed;
    }
    if let Ok(val) = env::var("REVOKED_TOKEN_RETENTION_SECONDS")
        && let Some(parsed) = parse_num_env::<u64>("REVOKED_TOKEN_RETENTION_SECONDS", &val)?
    {
        settings.jwt.revoked_token_retention_seconds = parsed;
    }
    if let Ok(val) = env::var("JWT_PRIVATE_KEY_PATH") {
        settings.jwt.private_key_path = val.trim().to_string();
    }
    if let Ok(val) = env::var("JWT_PUBLIC_KEY_PATH") {
        settings.jwt.public_key_path = val.trim().to_string();
    }

    if let Ok(val) = env::var("COOKIE_SECURE")
        && let Some(parsed) = parse_bool_env("COOKIE_SECURE", &val)?
    {
        settings.cookie.secure = parsed;
    }
    if let Ok(val) = env::var("COOKIE_SAME_SITE") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            settings.cookie.same_site = trimmed.to_string();
        }
    }
    if let Ok(val) = env::var("COOKIE_DOMAIN") {
        settings.cookie.domain = val.trim().to_string();
    }

    if let Ok(val) = env::var("RATE_LIMIT_ENABLED")
        && let Some(parsed) = parse_bool_env("RATE_LIMIT_ENABLED", &val)?
    {
        settings.rate_limit.enabled = parsed;
    }
    if let Ok(val) = env::var("RATE_LIMIT_AUTH_PER_MINUTE")
        && let Some(parsed) = parse_num_env::<u32>("RATE_LIMIT_AUTH_PER_MINUTE", &val)?
    {
        settings.rate_limit.auth_requests_per_minute = parsed;
    }
    if let Ok(val) = env::var("RATE_LIMIT_API_PER_MINUTE")
        && let Some(parsed) = parse_num_env::<u32>("RATE_LIMIT_API_PER_MINUTE", &val)?
    {
        settings.rate_limit.api_requests_per_minute = parsed;
    }
    if let Ok(val) = env::var("TRUST_PROXY_HEADERS")
        && let Some(parsed) = parse_bool_env("TRUST_PROXY_HEADERS", &val)?
    {
        settings.rate_limit.trust_proxy_headers = parsed;
    }
    if let Ok(val) = env::var("TRUST_CF_CONNECTING_IP")
        && let Some(parsed) = parse_bool_env("TRUST_CF_CONNECTING_IP", &val)?
    {
        settings.rate_limit.trust_cf_connecting_ip = parsed;
    }
    if let Ok(val) = env::var("TRUSTED_PROXY_CIDRS") {
        let cidrs: Vec<String> = val
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !cidrs.is_empty() {
            settings.rate_limit.trusted_proxy_cidrs = cidrs;
        }
    }

    if let Ok(val) = env::var("BOOTSTRAP_SUPER_ADMIN_EMAIL") {
        settings.bootstrap.super_admin_email = val.trim().to_string();
    }
    if let Some(val) = read_secret_env(
        "BOOTSTRAP_SUPER_ADMIN_PASSWORD",
        "BOOTSTRAP_SUPER_ADMIN_PASSWORD_FILE",
    )? {
        settings.bootstrap.super_admin_password = val;
    }
    if let Ok(val) = env::var("BOOTSTRAP_SUPER_ADMIN_FIRST_NAME") {
        settings.bootstrap.super_admin_first_name = val.trim().to_string();
    }
    if let Ok(val) = env::var("BOOTSTRAP_SUPER_ADMIN_LAST_NAME") {
        settings.bootstrap.super_admin_last_name = val.trim().to_string();
    }

    Ok(())
}
