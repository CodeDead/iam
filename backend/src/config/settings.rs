use std::{env, fmt, fs};

use config::{Config, File};
use serde::Deserialize;

use crate::{common::errors::AppError, middleware::rate_limit::Cidr};

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub environment: String,
    pub require_email_verification: bool,
    pub permission_cache_ttl_seconds: u64,
    pub enable_swagger_ui: Option<bool>,
    pub audit_log_retention_days: u64,
    pub allow_body_refresh_tokens: bool,
    pub reject_browser_origin_for_body_tokens: bool,
    pub argon2_max_concurrency: usize,
    pub max_failed_login_attempts: u32,
    pub account_lockout_seconds: u64,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            environment: "development".to_string(),
            require_email_verification: false,
            permission_cache_ttl_seconds: 30,
            enable_swagger_ui: None,
            audit_log_retention_days: 90,
            allow_body_refresh_tokens: true,
            reject_browser_origin_for_body_tokens: true,
            argon2_max_concurrency: 8,
            max_failed_login_attempts: 5,
            account_lockout_seconds: 900,
        }
    }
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
#[serde(default)]
pub struct ServerSettings {
    pub host: String,
    pub port: u16,
    pub frontend_url: String,
    pub allowed_origins: Vec<String>,
    pub allowed_body_token_origins: Vec<String>,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8080,
            frontend_url: "http://localhost:5173".to_string(),
            allowed_origins: vec!["http://localhost:5173".to_string()],
            allowed_body_token_origins: Vec::new(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct MongoDbSettings {
    pub uri: String,
    pub database: String,
    pub max_pool_size: u32,
    pub min_pool_size: u32,
}

impl Default for MongoDbSettings {
    fn default() -> Self {
        Self {
            uri: "mongodb://localhost:27017".to_string(),
            database: "user_management".to_string(),
            max_pool_size: 50,
            min_pool_size: 5,
        }
    }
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
#[serde(default)]
pub struct JwtSettings {
    pub issuer: String,
    pub audience: String,
    pub access_token_ttl: i64,
    pub refresh_token_ttl: i64,
    pub revoked_token_retention_seconds: u64,
    pub private_key_path: String,
    pub public_key_path: String,
}

impl Default for JwtSettings {
    fn default() -> Self {
        Self {
            issuer: "user-management-api".to_string(),
            audience: "user-management-client".to_string(),
            access_token_ttl: 900,
            refresh_token_ttl: 604_800,
            revoked_token_retention_seconds: 3_600,
            private_key_path: String::new(),
            public_key_path: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CookieSettings {
    pub refresh_cookie_name: String,
    pub csrf_cookie_name: String,
    pub secure: bool,
    pub same_site: String,
    pub domain: String,
}

impl Default for CookieSettings {
    fn default() -> Self {
        Self {
            refresh_cookie_name: "refresh_token".to_string(),
            csrf_cookie_name: "csrf_token".to_string(),
            secure: false,
            same_site: "Lax".to_string(),
            domain: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RateLimitSettings {
    pub enabled: bool,
    pub auth_requests_per_minute: u32,
    pub api_requests_per_minute: u32,
    pub trust_proxy_headers: bool,
    pub trust_cf_connecting_ip: bool,
    pub trusted_proxy_cidrs: Vec<String>,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            auth_requests_per_minute: 30,
            api_requests_per_minute: 300,
            trust_proxy_headers: false,
            trust_cf_connecting_ip: false,
            trusted_proxy_cidrs: default_trusted_proxy_cidrs(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct BootstrapSettings {
    pub super_admin_email: String,
    pub super_admin_password: String,
    pub super_admin_first_name: String,
    pub super_admin_last_name: String,
}

impl Default for BootstrapSettings {
    fn default() -> Self {
        Self {
            super_admin_email: "admin@example.com".to_string(),
            super_admin_password: String::new(),
            super_admin_first_name: "System".to_string(),
            super_admin_last_name: "Administrator".to_string(),
        }
    }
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub app: AppSettings,
    pub server: ServerSettings,
    pub mongodb: MongoDbSettings,
    pub jwt: JwtSettings,
    pub cookie: CookieSettings,
    pub rate_limit: RateLimitSettings,
    pub bootstrap: BootstrapSettings,
}

const MAX_ACCESS_TOKEN_TTL_SECONDS: i64 = 86_400; // 24 hours
const MAX_REFRESH_TOKEN_TTL_SECONDS: i64 = 31_536_000; // 365 days
const MAX_ACCOUNT_LOCKOUT_SECONDS: u64 = 2_592_000; // 30 days
const MAX_PERMISSION_CACHE_TTL_SECONDS: u64 = 300; // 5 minutes
const MAX_AUDIT_LOG_RETENTION_DAYS: u64 = (i32::MAX as u64) / 86_400; // MongoDB TTL expireAfterSeconds 32-bit int ceiling
const MAX_REVOKED_TOKEN_RETENTION_SECONDS: u64 = i32::MAX as u64;

impl Settings {
    pub fn load() -> Result<Self, AppError> {
        let _ = dotenvy::dotenv();

        let has_default = std::path::Path::new("config/default.toml").exists();
        let has_local = std::path::Path::new("config/local.toml").exists();

        let mut settings: Self = if has_default || has_local {
            let mut builder = Config::builder();
            if has_default {
                builder = builder.add_source(File::with_name("config/default").required(true));
            }
            if has_local {
                builder = builder.add_source(File::with_name("config/local").required(true));
            }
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

        if self.jwt.access_token_ttl <= 0
            || self.jwt.access_token_ttl > MAX_ACCESS_TOKEN_TTL_SECONDS
        {
            return Err(AppError::Internal(format!(
                "JWT_ACCESS_TOKEN_TTL must be between 1 and {MAX_ACCESS_TOKEN_TTL_SECONDS} seconds"
            )));
        }

        if self.jwt.refresh_token_ttl <= 0
            || self.jwt.refresh_token_ttl > MAX_REFRESH_TOKEN_TTL_SECONDS
        {
            return Err(AppError::Internal(format!(
                "JWT_REFRESH_TOKEN_TTL must be between 1 and {MAX_REFRESH_TOKEN_TTL_SECONDS} seconds"
            )));
        }

        if self.jwt.revoked_token_retention_seconds > MAX_REVOKED_TOKEN_RETENTION_SECONDS {
            return Err(AppError::Internal(format!(
                "REVOKED_TOKEN_RETENTION_SECONDS must be at most {MAX_REVOKED_TOKEN_RETENTION_SECONDS} seconds"
            )));
        }

        if self.app.audit_log_retention_days > MAX_AUDIT_LOG_RETENTION_DAYS {
            return Err(AppError::Internal(format!(
                "AUDIT_LOG_RETENTION_DAYS must be at most {MAX_AUDIT_LOG_RETENTION_DAYS} days"
            )));
        }

        if self.app.permission_cache_ttl_seconds > MAX_PERMISSION_CACHE_TTL_SECONDS {
            return Err(AppError::Internal(format!(
                "PERMISSION_CACHE_TTL_SECONDS must be at most {MAX_PERMISSION_CACHE_TTL_SECONDS} seconds"
            )));
        }

        if !(1..=64).contains(&self.app.argon2_max_concurrency) {
            return Err(AppError::Internal(
                "ARGON2_MAX_CONCURRENCY must be between 1 and 64".to_string(),
            ));
        }

        if self.app.max_failed_login_attempts > 0
            && (self.app.account_lockout_seconds == 0
                || self.app.account_lockout_seconds > MAX_ACCOUNT_LOCKOUT_SECONDS)
        {
            return Err(AppError::Internal(format!(
                "AUTH_ACCOUNT_LOCKOUT_SECONDS must be between 1 and {MAX_ACCOUNT_LOCKOUT_SECONDS} when AUTH_MAX_FAILED_LOGIN_ATTEMPTS > 0"
            )));
        }

        if self.rate_limit.enabled
            && (self.rate_limit.auth_requests_per_minute == 0
                || self.rate_limit.api_requests_per_minute == 0)
        {
            return Err(AppError::Internal(
                "RATE_LIMIT_AUTH_PER_MINUTE and RATE_LIMIT_API_PER_MINUTE must be positive when RATE_LIMIT_ENABLED=true"
                    .to_string(),
            ));
        }

        if !is_valid_cookie_name(&self.cookie.refresh_cookie_name)
            || !is_valid_cookie_name(&self.cookie.csrf_cookie_name)
            || self.cookie.refresh_cookie_name == self.cookie.csrf_cookie_name
        {
            return Err(AppError::Internal(
                "Cookie names must be non-empty, distinct, valid RFC 6265 token names".to_string(),
            ));
        }

        let trimmed_domain = self.cookie.domain.trim();
        if !trimmed_domain.is_empty() && !is_valid_cookie_domain(trimmed_domain) {
            return Err(AppError::Internal(format!(
                "COOKIE_DOMAIN '{}' is not a valid cookie domain",
                self.cookie.domain
            )));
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

        // Prevent web origins from also appearing in ALLOWED_BODY_TOKEN_ORIGINS.
        if self.app.allow_body_refresh_tokens && !self.server.allowed_body_token_origins.is_empty()
        {
            let web_origins: std::collections::HashSet<String> = self
                .server
                .allowed_origins
                .iter()
                .chain(std::iter::once(&self.server.frontend_url))
                .map(|o| o.trim().trim_end_matches('/').to_ascii_lowercase())
                .filter(|o| !o.is_empty())
                .collect();
            for body_origin in &self.server.allowed_body_token_origins {
                let normalized = body_origin
                    .trim()
                    .trim_end_matches('/')
                    .to_ascii_lowercase();
                if web_origins.contains(&normalized) {
                    return Err(AppError::Internal(format!(
                        "Origin '{body_origin}' cannot appear in both web origins (FRONTEND_URL/ALLOWED_ORIGINS) and ALLOWED_BODY_TOKEN_ORIGINS"
                    )));
                }
            }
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
            if !is_valid_https_origin(&self.server.frontend_url) {
                return Err(AppError::Internal(format!(
                    "FRONTEND_URL '{}' must be a valid https:// origin in production",
                    self.server.frontend_url
                )));
            }
            for origin in &self.server.allowed_origins {
                if !is_valid_https_origin(origin) {
                    return Err(AppError::Internal(format!(
                        "ALLOWED_ORIGINS entry '{}' must be a valid https:// origin in production",
                        origin
                    )));
                }
            }
            for origin in &self.server.allowed_body_token_origins {
                if !is_valid_body_token_origin_in_prod(origin) {
                    return Err(AppError::Internal(format!(
                        "Origin '{}' is forbidden in ALLOWED_BODY_TOKEN_ORIGINS in production (only https://, custom WebView schemes, or loopback WebView origins like http://tauri.localhost are permitted)",
                        origin
                    )));
                }
            }
        }

        Ok(())
    }
}

fn is_valid_cookie_domain(domain: &str) -> bool {
    let bare = domain.strip_prefix('.').unwrap_or(domain);
    !bare.is_empty()
        && bare.len() <= 253
        && !bare.starts_with('.')
        && !bare.ends_with('.')
        && !bare.contains("..")
        && bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        && bare
            .split('.')
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
}

fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_origin_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        && host
            .split('.')
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
}

fn is_valid_origin_authority(authority: &str) -> bool {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 literal: [::1] or [::1]:8080
        let Some((host, after)) = rest.split_once(']') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return match after {
            "" => true,
            port_part => port_part
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0)),
        };
    }
    match authority.split_once(':') {
        Some((host, port)) => {
            is_valid_origin_host(host)
                && !port.contains(':')
                && port.parse::<u16>().is_ok_and(|n| n > 0)
        }
        None => is_valid_origin_host(authority),
    }
}

fn is_valid_https_origin(raw: &str) -> bool {
    let normalized = raw.trim().trim_end_matches('/');
    let prefix_len = "https://".len();
    let Some(prefix) = normalized.get(..prefix_len) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("https://") {
        return false;
    }
    let Some(authority) = normalized.get(prefix_len..) else {
        return false;
    };
    is_valid_origin_authority(authority)
}

fn is_allowed_local_webview_http_origin(normalized: &str) -> bool {
    let Some(host_port) = normalized.strip_prefix("http://") else {
        return false;
    };
    if !is_valid_origin_authority(host_port) {
        return false;
    }
    if let Some(rest) = host_port.strip_prefix('[') {
        return rest.split_once(']').is_some_and(|(host, _)| host == "::1");
    }
    let host = host_port.split(':').next().unwrap_or_default();
    matches!(host, "tauri.localhost" | "localhost" | "127.0.0.1")
}

fn is_valid_body_token_origin_in_prod(raw: &str) -> bool {
    let normalized = raw.trim().trim_end_matches('/').to_ascii_lowercase();
    if normalized.starts_with("https://") {
        return is_valid_https_origin(raw);
    }
    if normalized.starts_with("http://") {
        return is_allowed_local_webview_http_origin(&normalized);
    }
    let Some((scheme, authority)) = normalized.split_once("://") else {
        return false;
    };
    let valid_scheme = !scheme.is_empty()
        && !matches!(scheme, "file" | "javascript" | "data" | "blob" | "about")
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    valid_scheme && is_valid_origin_authority(authority)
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
            let previous_frontend = settings.server.frontend_url.trim().trim_end_matches('/');
            let only_default_origin = settings.server.allowed_origins.is_empty()
                || (settings.server.allowed_origins.len() == 1
                    && settings.server.allowed_origins[0]
                        .trim()
                        .trim_end_matches('/')
                        .eq_ignore_ascii_case(previous_frontend));
            settings.server.frontend_url = trimmed.clone();
            if only_default_origin {
                settings.server.allowed_origins = vec![trimmed];
            } else if !settings.server.allowed_origins.iter().any(|o| {
                o.trim()
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case(&trimmed)
            }) {
                settings.server.allowed_origins.push(trimmed);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_security_enforces_permission_cache_ttl_upper_bound() {
        let mut settings = Settings::default();
        settings.app.permission_cache_ttl_seconds = MAX_PERMISSION_CACHE_TTL_SECONDS;
        assert!(settings.validate_security().is_ok());

        settings.app.permission_cache_ttl_seconds = MAX_PERMISSION_CACHE_TTL_SECONDS + 1;
        let result = settings.validate_security();
        assert!(result.is_err());
        if let Err(err) = result {
            assert!(
                err.to_string().contains("PERMISSION_CACHE_TTL_SECONDS"),
                "unexpected error: {err}"
            );
        }
    }
}
