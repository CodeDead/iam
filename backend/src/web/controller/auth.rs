use std::{future::Future, pin::Pin};

use actix_web::{
    FromRequest, HttpRequest, HttpResponse,
    cookie::{Cookie, SameSite, time::Duration as CookieDuration},
    dev::Payload,
    http::header,
    web,
};
use futures_util::StreamExt;
use mongodb::bson::DateTime as BsonDateTime;

use crate::{
    app::AppState,
    common::{
        errors::AppError,
        responses::{ApiResponse, EmptyData, ErrorResponse},
    },
    config::{Settings, settings::CookieSettings},
    middleware::{
        AuthenticatedUser, CSRF_HEADER_NAME, ProxyTrustConfig, extract_client_ip,
        validate_csrf_double_submit,
    },
    repository::auth::dao::refresh_token::RefreshTokenTransport,
    security::jwt::JWT_LEEWAY_SECONDS,
    web::dto::auth::{
        AuthTokenResponse, LoginRequest, MeResponse, RefreshTokenRequest, RegisterRequest,
    },
};

pub const AUTH_TRANSPORT_HEADER: &str = "X-Auth-Transport";
const MAX_REFRESH_BODY_BYTES: usize = 4_096;
const MAX_REFRESH_TOKEN_LEN: usize = 512;

pub struct OptionalRefreshBody(pub Option<String>);

impl FromRequest for OptionalRefreshBody {
    type Error = AppError;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, payload: &mut Payload) -> Self::Future {
        let req = req.clone();
        let mut payload = payload.take();

        Box::pin(async move {
            let mut body = web::BytesMut::new();
            while let Some(chunk) = payload.next().await {
                let chunk = chunk.map_err(|_| {
                    AppError::bad_request("INVALID_JSON_PAYLOAD", "Failed to read request body")
                })?;
                if body.len().saturating_add(chunk.len()) > MAX_REFRESH_BODY_BYTES {
                    return Err(AppError::bad_request(
                        "INVALID_JSON_PAYLOAD",
                        "Refresh token request body is too large",
                    ));
                }
                body.extend_from_slice(&chunk);
            }

            let bytes = body.freeze();
            if bytes.trim_ascii().is_empty() {
                return Ok(Self(None));
            }

            let is_json_content_type = req
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));

            if !is_json_content_type {
                return Err(AppError::bad_request(
                    "INVALID_CONTENT_TYPE",
                    "Content-Type must be application/json when supplying a request body",
                ));
            }

            let mut inner_payload = Payload::from(bytes);
            let parsed = web::Json::<RefreshTokenRequest>::from_request(&req, &mut inner_payload)
                .await
                .map_err(|_| {
                    AppError::bad_request(
                        "INVALID_JSON_PAYLOAD",
                        "Invalid or malformed JSON request body",
                    )
                })?
                .into_inner();

            let token = parsed.refresh_token.filter(|t| !t.trim().is_empty());
            if let Some(ref raw) = token
                && raw.len() > MAX_REFRESH_TOKEN_LEN
            {
                return Err(AppError::bad_request(
                    "INVALID_JSON_PAYLOAD",
                    "Refresh token exceeds maximum allowed length",
                ));
            }

            Ok(Self(token))
        })
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/register",
    tag = "Authentication",
    params(
        ("X-Auth-Transport" = Option<String>, Header, description = "Optional refresh token transport: 'cookie' (default, browser HttpOnly cookie + CSRF) or 'body' (JSON response refresh_token for non-browser/desktop/WebView clients)")
    ),
    request_body = RegisterRequest,
    responses(
        (status = 201, description = "User registered successfully", body = ApiResponse<AuthTokenResponse>),
        (status = 400, description = "Invalid request payload or X-Auth-Transport header", body = ErrorResponse),
        (status = 403, description = "JSON-body refresh tokens disabled or browser origin forbidden", body = ErrorResponse),
        (status = 409, description = "Email or organisation already exists", body = ErrorResponse),
        (status = 422, description = "Validation error", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse)
    )
)]
pub async fn register(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<RegisterRequest>,
) -> Result<HttpResponse, AppError> {
    let transport = parse_requested_transport(&req)?.unwrap_or(RefreshTokenTransport::Cookie);
    if transport == RefreshTokenTransport::Body {
        enforce_body_transport_policy(&req, &state.settings, true)?;
    } else {
        validate_cookie_origin_if_present(&req, &state.settings)?;
    }

    let (user_agent, ip) = extract_client_meta(&req, &state.proxy_trust);
    let session = state
        .auth_service
        .register(body.into_inner(), transport, user_agent, ip)
        .await?;

    let mut response = HttpResponse::Created();
    if session.transport == RefreshTokenTransport::Cookie
        && let (Some(raw_refresh), Some(csrf)) = (&session.raw_refresh_token, &session.csrf_token)
    {
        attach_auth_cookies(
            &mut response,
            &state.settings.cookie,
            state.settings.jwt.refresh_token_ttl,
            raw_refresh,
            csrf,
        );
    }

    Ok(response.json(ApiResponse {
        success: true,
        data: session.response,
        message: "Account registered successfully".to_string(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    tag = "Authentication",
    params(
        ("X-Auth-Transport" = Option<String>, Header, description = "Optional refresh token transport: 'cookie' (default, browser HttpOnly cookie + CSRF) or 'body' (JSON response refresh_token for non-browser/desktop/WebView clients)")
    ),
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Authenticated successfully", body = ApiResponse<AuthTokenResponse>),
        (status = 400, description = "Invalid request payload or X-Auth-Transport header", body = ErrorResponse),
        (status = 401, description = "Invalid credentials", body = ErrorResponse),
        (status = 403, description = "Account disabled, locked, unverified, or body transport forbidden", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse)
    )
)]
pub async fn login(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<LoginRequest>,
) -> Result<HttpResponse, AppError> {
    let transport = parse_requested_transport(&req)?.unwrap_or(RefreshTokenTransport::Cookie);
    if transport == RefreshTokenTransport::Body {
        enforce_body_transport_policy(&req, &state.settings, true)?;
    } else {
        validate_cookie_origin_if_present(&req, &state.settings)?;
    }

    let (user_agent, ip) = extract_client_meta(&req, &state.proxy_trust);
    let session = state
        .auth_service
        .login(body.into_inner(), transport, user_agent, ip)
        .await?;

    let mut response = HttpResponse::Ok();
    if session.transport == RefreshTokenTransport::Cookie
        && let (Some(raw_refresh), Some(csrf)) = (&session.raw_refresh_token, &session.csrf_token)
    {
        attach_auth_cookies(
            &mut response,
            &state.settings.cookie,
            state.settings.jwt.refresh_token_ttl,
            raw_refresh,
            csrf,
        );
    }

    Ok(response.json(ApiResponse {
        success: true,
        data: session.response,
        message: "Signed in successfully".to_string(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/refresh",
    tag = "Authentication",
    params(
        ("X-CSRF-Token" = Option<String>, Header, description = "Double-submit CSRF token matching the csrf_token cookie (required when refreshing via HttpOnly refresh_token cookie)"),
        ("X-Auth-Transport" = Option<String>, Header, description = "Optional refresh token transport validation header ('cookie' or 'body'); must match the token's original transport")
    ),
    request_body(
        content = Option<RefreshTokenRequest>,
        description = "Optional JSON body containing refresh_token for non-browser/desktop/WebView clients; omit or send {} when using the HttpOnly refresh_token cookie"
    ),
    responses(
        (status = 200, description = "Access token refreshed", body = ApiResponse<AuthTokenResponse>),
        (status = 400, description = "Ambiguous refresh token, mismatched transport, or invalid JSON payload", body = ErrorResponse),
        (status = 401, description = "Refresh token missing, invalid, expired, or reused", body = ErrorResponse),
        (status = 403, description = "CSRF validation failed, body transport disabled/forbidden, or account inactive", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse)
    )
)]
pub async fn refresh(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: OptionalRefreshBody,
) -> Result<HttpResponse, AppError> {
    let cookie_token = req
        .cookie(&state.settings.cookie.refresh_cookie_name)
        .map(|c| c.value().to_string())
        .filter(|v| !v.trim().is_empty());
    let body_token = body.0;
    let header_transport = parse_requested_transport(&req)?;

    if cookie_token.is_some() && body_token.is_some() {
        return Err(AppError::bad_request(
            "AMBIGUOUS_REFRESH_TOKEN",
            "Cannot supply refresh token in both cookie and request body",
        ));
    }

    let (user_agent, ip) = extract_client_meta(&req, &state.proxy_trust);

    let session = if let Some(raw_refresh) = body_token {
        if header_transport == Some(RefreshTokenTransport::Cookie) {
            return Err(AppError::bad_request(
                "REFRESH_TOKEN_TRANSPORT_MISMATCH",
                "Cannot request cookie transport when authenticating with a body refresh token",
            ));
        }
        enforce_body_transport_policy(&req, &state.settings, true)?;
        state
            .auth_service
            .refresh(
                &raw_refresh,
                RefreshTokenTransport::Body,
                None,
                user_agent,
                ip,
            )
            .await?
    } else if let Some(raw_refresh) = cookie_token {
        if header_transport == Some(RefreshTokenTransport::Body) {
            return Err(AppError::bad_request(
                "REFRESH_TOKEN_TRANSPORT_MISMATCH",
                "Cookie-authenticated sessions cannot switch to JSON-body refresh tokens",
            ));
        }
        validate_cookie_origin_if_present(&req, &state.settings)?;
        validate_csrf_double_submit(&req, &state.settings.cookie)?;
        let presented_csrf = extract_csrf_header(&req);
        state
            .auth_service
            .refresh(
                &raw_refresh,
                RefreshTokenTransport::Cookie,
                presented_csrf.as_deref(),
                user_agent,
                ip,
            )
            .await?
    } else {
        return Err(AppError::unauthorized(
            "MISSING_REFRESH_TOKEN",
            "Refresh token cookie or request body is missing",
        ));
    };

    let mut response = HttpResponse::Ok();
    if session.transport == RefreshTokenTransport::Cookie
        && let (Some(raw_refresh), Some(csrf)) = (&session.raw_refresh_token, &session.csrf_token)
    {
        attach_auth_cookies(
            &mut response,
            &state.settings.cookie,
            state.settings.jwt.refresh_token_ttl,
            raw_refresh,
            csrf,
        );
    }

    Ok(response.json(ApiResponse {
        success: true,
        data: session.response,
        message: "Session refreshed successfully".to_string(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    tag = "Authentication",
    params(
        ("X-CSRF-Token" = Option<String>, Header, description = "Double-submit CSRF token required when the HttpOnly refresh_token cookie is present"),
        ("X-Auth-Transport" = Option<String>, Header, description = "Optional refresh token transport validation header ('cookie' or 'body'); must match the token's original transport")
    ),
    request_body(
        content = Option<RefreshTokenRequest>,
        description = "Optional JSON body containing refresh_token for non-browser/desktop/WebView clients"
    ),
    responses(
        (status = 200, description = "Signed out successfully", body = ApiResponse<EmptyData>),
        (status = 400, description = "Ambiguous refresh token, mismatched transport, or invalid JSON payload", body = ErrorResponse),
        (status = 403, description = "CSRF validation failed or browser origin forbidden", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse)
    )
)]
pub async fn logout(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: OptionalRefreshBody,
) -> Result<HttpResponse, AppError> {
    let cookie_token = req
        .cookie(&state.settings.cookie.refresh_cookie_name)
        .map(|c| c.value().to_string())
        .filter(|v| !v.trim().is_empty());
    let body_token = body.0;
    let header_transport = parse_requested_transport(&req)?;

    if cookie_token.is_some() && body_token.is_some() {
        return Err(AppError::bad_request(
            "AMBIGUOUS_REFRESH_TOKEN",
            "Cannot supply refresh token in both cookie and request body",
        ));
    }

    let access_token_jti = extract_valid_access_token_jti(&req, &state);
    let mut response = HttpResponse::Ok();

    if let Some(raw_refresh) = body_token {
        if header_transport == Some(RefreshTokenTransport::Cookie) {
            return Err(AppError::bad_request(
                "REFRESH_TOKEN_TRANSPORT_MISMATCH",
                "Cannot request cookie transport when signing out with a body refresh token",
            ));
        }
        enforce_body_transport_policy(&req, &state.settings, false)?;
        state
            .auth_service
            .logout(
                Some(&raw_refresh),
                Some(RefreshTokenTransport::Body),
                None,
                access_token_jti,
            )
            .await?;
    } else if let Some(raw_refresh) = cookie_token {
        if header_transport == Some(RefreshTokenTransport::Body) {
            return Err(AppError::bad_request(
                "REFRESH_TOKEN_TRANSPORT_MISMATCH",
                "Cookie-authenticated sessions cannot use body transport for logout",
            ));
        }
        validate_cookie_origin_if_present(&req, &state.settings)?;
        validate_csrf_double_submit(&req, &state.settings.cookie)?;
        let presented_csrf = extract_csrf_header(&req);
        state
            .auth_service
            .logout(
                Some(&raw_refresh),
                Some(RefreshTokenTransport::Cookie),
                presented_csrf.as_deref(),
                access_token_jti,
            )
            .await?;
        clear_auth_cookies(&mut response, &state.settings.cookie);
    } else if header_transport != Some(RefreshTokenTransport::Body) {
        validate_cookie_origin_if_present(&req, &state.settings)?;
        if is_untrusted_fetch_site(&req) && !has_allowed_origin(&req, &state.settings) {
            return Err(AppError::forbidden(
                "CSRF_VALIDATION_FAILED",
                "Cross-site logout requests are not permitted",
            ));
        }
        state
            .auth_service
            .logout(None, None, None, access_token_jti)
            .await?;
        clear_auth_cookies(&mut response, &state.settings.cookie);
    } else {
        state
            .auth_service
            .logout(None, None, None, access_token_jti)
            .await?;
    }

    Ok(response.json(ApiResponse {
        success: true,
        data: EmptyData {},
        message: "Signed out successfully".to_string(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/logout-all",
    tag = "Authentication",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "All active sessions revoked", body = ApiResponse<EmptyData>),
        (status = 401, description = "Unauthenticated")
    )
)]
pub async fn logout_all(
    actor: AuthenticatedUser,
    state: web::Data<AppState>,
) -> Result<HttpResponse, AppError> {
    state.auth_service.logout_all(&actor).await?;

    let mut response = HttpResponse::Ok();
    clear_auth_cookies(&mut response, &state.settings.cookie);

    Ok(response.json(ApiResponse {
        success: true,
        data: EmptyData {},
        message: "All active sessions have been revoked".to_string(),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/me",
    tag = "Authentication",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Current authenticated user and effective permissions", body = ApiResponse<MeResponse>),
        (status = 401, description = "Unauthenticated")
    )
)]
pub async fn me(
    actor: AuthenticatedUser,
    state: web::Data<AppState>,
) -> Result<HttpResponse, AppError> {
    let data = state.auth_service.me(&actor).await?;
    Ok(ApiResponse::ok(
        data,
        "Authenticated user retrieved successfully",
    ))
}

fn parse_requested_transport(req: &HttpRequest) -> Result<Option<RefreshTokenTransport>, AppError> {
    let mut values = req.headers().get_all(AUTH_TRANSPORT_HEADER);
    let Some(header_value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AppError::bad_request(
            "INVALID_AUTH_TRANSPORT",
            "Duplicate X-Auth-Transport headers are not allowed",
        ));
    }

    let raw = header_value.to_str().map_err(|_| {
        AppError::bad_request(
            "INVALID_AUTH_TRANSPORT",
            "X-Auth-Transport header must be 'cookie' or 'body'",
        )
    })?;

    match raw.trim().to_ascii_lowercase().as_str() {
        "cookie" => Ok(Some(RefreshTokenTransport::Cookie)),
        "body" => Ok(Some(RefreshTokenTransport::Body)),
        _ => Err(AppError::bad_request(
            "INVALID_AUTH_TRANSPORT",
            "X-Auth-Transport header must be 'cookie' or 'body'",
        )),
    }
}

fn normalize_origin(origin: &str) -> String {
    origin.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn enforce_body_transport_policy(
    req: &HttpRequest,
    settings: &Settings,
    require_enabled: bool,
) -> Result<(), AppError> {
    if require_enabled && !settings.app.allow_body_refresh_tokens {
        return Err(AppError::forbidden(
            "BODY_REFRESH_TOKENS_DISABLED",
            "JSON-body refresh tokens are disabled on this server",
        ));
    }

    let is_same_origin_fetch = req.headers().get_all("sec-fetch-site").any(|v| {
        v.to_str()
            .is_ok_and(|s| s.trim().eq_ignore_ascii_case("same-origin"))
    });

    let mut origins = req.headers().get_all(header::ORIGIN);
    if let Some(origin_header) = origins.next() {
        if origins.next().is_some() {
            return Err(AppError::forbidden(
                "BROWSER_ORIGIN_FORBIDDEN",
                "Duplicate Origin headers are not allowed for JSON-body refresh token requests",
            ));
        }

        let raw_origin = origin_header.to_str().map_err(|_| {
            AppError::forbidden(
                "BROWSER_ORIGIN_FORBIDDEN",
                "Invalid Origin header for JSON-body refresh token request",
            )
        })?;
        let origin = normalize_origin(raw_origin);

        let is_allowed_body_origin = settings
            .server
            .allowed_body_token_origins
            .iter()
            .any(|allowed| normalize_origin(allowed) == origin);
        if is_allowed_body_origin {
            return Ok(());
        }

        let is_web_origin = normalize_origin(&settings.server.frontend_url) == origin
            || settings
                .server
                .allowed_origins
                .iter()
                .any(|allowed| normalize_origin(allowed) == origin);
        if is_web_origin || is_same_origin_fetch {
            return Err(AppError::forbidden(
                "BROWSER_ORIGIN_FORBIDDEN",
                "Web browser origins must use cookie-based refresh tokens",
            ));
        }

        if settings.app.reject_browser_origin_for_body_tokens {
            return Err(AppError::forbidden(
                "BROWSER_ORIGIN_FORBIDDEN",
                "Origin is not allowed to use JSON-body refresh tokens; configure ALLOWED_BODY_TOKEN_ORIGINS for WebView clients",
            ));
        }
    } else if is_same_origin_fetch
        || (settings.app.reject_browser_origin_for_body_tokens
            && req.headers().contains_key("sec-fetch-site"))
    {
        return Err(AppError::forbidden(
            "BROWSER_ORIGIN_FORBIDDEN",
            "Browser fetch requests without an allowlisted body-token origin must use cookie-based refresh tokens",
        ));
    }

    Ok(())
}

fn extract_csrf_header(req: &HttpRequest) -> Option<String> {
    req.headers()
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string)
}

fn extract_valid_access_token_jti(
    req: &HttpRequest,
    state: &AppState,
) -> Option<(String, BsonDateTime)> {
    let header_value = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let mut parts = header_value.splitn(2, ' ');
    let scheme = parts.next().unwrap_or_default();
    let token = parts.next().unwrap_or_default().trim();
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return None;
    }
    let claims = state.jwt_service.verify_access_token(token).ok()?;
    let exp_secs = i64::try_from(claims.exp).ok()?;
    // Keep the JTI denylist entry past JWT validation leeway (+ safety margin) so a logged-out
    // token cannot be accepted during the [exp, exp + leeway] window.
    let denylist_until_secs = exp_secs
        .saturating_add(JWT_LEEWAY_SECONDS as i64)
        .saturating_add(5);
    let expires_at = BsonDateTime::from_millis(denylist_until_secs.saturating_mul(1_000));
    Some((claims.jti, expires_at))
}

fn has_allowed_origin(req: &HttpRequest, settings: &Settings) -> bool {
    let mut origins = req.headers().get_all(header::ORIGIN);
    let Some(origin_header) = origins.next() else {
        return false;
    };
    if origins.next().is_some() {
        return false;
    }
    let Ok(raw_origin) = origin_header.to_str() else {
        return false;
    };
    let origin = normalize_origin(raw_origin);
    if !settings.server.allowed_origins.is_empty() {
        settings
            .server
            .allowed_origins
            .iter()
            .any(|allowed| normalize_origin(allowed) == origin)
    } else {
        normalize_origin(&settings.server.frontend_url) == origin
    }
}

fn is_untrusted_fetch_site(req: &HttpRequest) -> bool {
    req.headers().get_all("sec-fetch-site").any(|v| {
        v.to_str().is_ok_and(|s| {
            let normalized = s.trim();
            normalized.eq_ignore_ascii_case("cross-site")
                || normalized.eq_ignore_ascii_case("same-site")
        })
    })
}

fn validate_cookie_origin_if_present(
    req: &HttpRequest,
    settings: &Settings,
) -> Result<(), AppError> {
    if req.headers().contains_key(header::ORIGIN) && !has_allowed_origin(req, settings) {
        return Err(AppError::forbidden(
            "CSRF_VALIDATION_FAILED",
            "Request origin is not permitted for cookie authentication",
        ));
    }
    Ok(())
}

fn extract_client_meta(
    req: &HttpRequest,
    proxy_trust: &ProxyTrustConfig,
) -> (Option<String>, Option<String>) {
    let user_agent = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(256)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty());
    let ip = extract_client_ip(req, proxy_trust);
    (user_agent, ip)
}

fn parse_same_site(value: &str) -> SameSite {
    match value.trim().to_ascii_lowercase().as_str() {
        "strict" => SameSite::Strict,
        "none" => SameSite::None,
        _ => SameSite::Lax,
    }
}

fn attach_auth_cookies(
    response: &mut actix_web::HttpResponseBuilder,
    settings: &CookieSettings,
    refresh_ttl_seconds: i64,
    raw_refresh: &str,
    csrf_token: &str,
) {
    let same_site = parse_same_site(&settings.same_site);
    let max_age = CookieDuration::seconds(refresh_ttl_seconds);

    let mut refresh_builder = Cookie::build(
        settings.refresh_cookie_name.clone(),
        raw_refresh.to_string(),
    )
    .http_only(true)
    .secure(settings.secure)
    .same_site(same_site)
    .path("/api/v1/auth")
    .max_age(max_age);

    let mut csrf_builder = Cookie::build(settings.csrf_cookie_name.clone(), csrf_token.to_string())
        .http_only(false)
        .secure(settings.secure)
        .same_site(same_site)
        .path("/")
        .max_age(max_age);

    let domain = settings.domain.trim();
    if !domain.is_empty() {
        refresh_builder = refresh_builder.domain(domain.to_string());
        csrf_builder = csrf_builder.domain(domain.to_string());
    }

    response.cookie(refresh_builder.finish());
    response.cookie(csrf_builder.finish());
}

pub(crate) fn clear_auth_cookies(
    response: &mut actix_web::HttpResponseBuilder,
    settings: &CookieSettings,
) {
    let same_site = parse_same_site(&settings.same_site);
    let mut refresh_cookie_builder = Cookie::build(settings.refresh_cookie_name.clone(), "")
        .http_only(true)
        .secure(settings.secure)
        .same_site(same_site)
        .path("/api/v1/auth");

    let mut csrf_cookie_builder = Cookie::build(settings.csrf_cookie_name.clone(), "")
        .http_only(false)
        .secure(settings.secure)
        .same_site(same_site)
        .path("/");

    let domain = settings.domain.trim();
    if !domain.is_empty() {
        refresh_cookie_builder = refresh_cookie_builder.domain(domain.to_string());
        csrf_cookie_builder = csrf_cookie_builder.domain(domain.to_string());
    }

    let mut refresh_cookie = refresh_cookie_builder.finish();
    refresh_cookie.make_removal();
    let mut csrf_cookie = csrf_cookie_builder.finish();
    csrf_cookie.make_removal();

    response.cookie(refresh_cookie);
    response.cookie(csrf_cookie);
}
