use std::time::Duration;

use actix_web::{App, HttpServer, web};
use tracing::info;
use tracing_actix_web::TracingLogger;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use auth_backend::{
    app::{AppState, build_cors, configure_app_services},
    config::Settings,
    middleware::RequestIdAndSecurityHeaders,
    security::password::{init_argon2_concurrency, prewarm_dummy_password_hash},
};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let settings = match Settings::load() {
        Ok(s) => s,
        Err(err) => {
            init_tracing(false);
            tracing::error!(error = %err, "Failed to load application configuration");
            return Err(std::io::Error::other(err.to_string()));
        }
    };

    init_tracing(settings.is_production());
    init_argon2_concurrency(settings.app.argon2_max_concurrency);
    prewarm_dummy_password_hash();

    let bind_addr = format!("{}:{}", settings.server.host, settings.server.port);
    let state = match AppState::from_mongodb(settings).await {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = %err, "Failed to initialize application state");
            return Err(std::io::Error::other(err.to_string()));
        }
    };

    let shared_state = web::Data::new(state);
    let enable_hsts = shared_state.settings.cookie.secure || shared_state.settings.is_production();
    info!(
        address = %bind_addr,
        environment = %shared_state.settings.app.environment,
        trust_proxy_headers = shared_state.settings.rate_limit.trust_proxy_headers,
        trust_cf_connecting_ip = shared_state.settings.rate_limit.trust_cf_connecting_ip,
        rate_limit_enabled = shared_state.settings.rate_limit.enabled,
        swagger_enabled = shared_state.settings.is_swagger_enabled(),
        allow_body_refresh_tokens = shared_state.settings.app.allow_body_refresh_tokens,
        reject_browser_origin_for_body_tokens = shared_state.settings.app.reject_browser_origin_for_body_tokens,
        allowed_body_token_origins_count = shared_state.settings.server.allowed_body_token_origins.len(),
        "Starting HTTP server"
    );

    HttpServer::new(move || {
        let cors = build_cors(&shared_state.settings);
        App::new()
            .wrap(TracingLogger::default())
            .wrap(RequestIdAndSecurityHeaders::with_hsts(enable_hsts))
            .wrap(cors)
            .configure(|cfg| configure_app_services(cfg, shared_state.clone()))
    })
    .client_request_timeout(Duration::from_secs(15))
    .keep_alive(Duration::from_secs(30))
    .bind(&bind_addr)?
    .run()
    .await
}

fn init_tracing(json_format: bool) {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,auth_backend=debug,actix_web=info"));

    if json_format {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(tracing_subscriber::fmt::layer().json())
            .init();
    } else {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(tracing_subscriber::fmt::layer().compact())
            .init();
    }
}
