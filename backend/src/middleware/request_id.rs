use std::{
    future::{Future, Ready, ready},
    pin::Pin,
    rc::Rc,
};

use actix_web::{
    Error, HttpMessage,
    body::MessageBody,
    dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready},
    http::header::{HeaderName, HeaderValue},
};
use tracing_actix_web::{DefaultRootSpanBuilder, RootSpanBuilder, root_span};
use uuid::Uuid;

pub const REQUEST_ID_HEADER: &str = "x-request-id";

#[derive(Debug, Clone)]
pub struct RequestId(pub String);

/// Attaches the validated `X-Request-Id` value (inserted by `RequestIdAndSecurityHeaders`)
/// onto the root `tracing-actix-web` span so server logs correlate directly with responses.
pub struct RequestIdRootSpanBuilder;

impl RootSpanBuilder for RequestIdRootSpanBuilder {
    fn on_request_start(request: &ServiceRequest) -> tracing::Span {
        let client_request_id = request
            .extensions()
            .get::<RequestId>()
            .map(|id| id.0.clone())
            .unwrap_or_default();
        root_span!(request, client_request_id = %client_request_id)
    }

    fn on_request_end<B: MessageBody>(
        span: tracing::Span,
        outcome: &Result<ServiceResponse<B>, Error>,
    ) {
        DefaultRootSpanBuilder::on_request_end(span, outcome);
    }
}

#[derive(Default, Clone)]
pub struct RequestIdAndSecurityHeaders {
    enable_hsts: bool,
    enable_swagger_ui: bool,
}

impl RequestIdAndSecurityHeaders {
    pub fn with_hsts(enable_hsts: bool) -> Self {
        Self {
            enable_hsts,
            enable_swagger_ui: false,
        }
    }

    pub fn with_config(enable_hsts: bool, enable_swagger_ui: bool) -> Self {
        Self {
            enable_hsts,
            enable_swagger_ui,
        }
    }
}

fn is_valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn apply_security_headers(
    headers: &mut actix_web::http::header::HeaderMap,
    request_id: &str,
    enable_hsts: bool,
    is_swagger_ui: bool,
) {
    if let Ok(val) = HeaderValue::from_str(request_id) {
        headers.insert(HeaderName::from_static(REQUEST_ID_HEADER), val);
    }
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if is_swagger_ui {
        // Keep clickjacking protection active even on Swagger UI pages.
        headers.insert(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("frame-ancestors 'none'"),
        );
    } else {
        headers.insert(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        );
    }
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-store"),
    );
    if enable_hsts {
        headers.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
}

impl<S, B> Transform<S, ServiceRequest> for RequestIdAndSecurityHeaders
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type InitError = ();
    type Transform = RequestIdMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(RequestIdMiddlewareService {
            service: Rc::new(service),
            enable_hsts: self.enable_hsts,
            enable_swagger_ui: self.enable_swagger_ui,
        }))
    }
}

pub struct RequestIdMiddlewareService<S> {
    service: Rc<S>,
    enable_hsts: bool,
    enable_swagger_ui: bool,
}

impl<S, B> Service<ServiceRequest> for RequestIdMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        let enable_hsts = self.enable_hsts;
        let enable_swagger_ui = self.enable_swagger_ui;
        let request_id = req
            .headers()
            .get(REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .filter(|v| is_valid_request_id(v))
            .map(ToString::to_string)
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        req.extensions_mut().insert(RequestId(request_id.clone()));
        let is_swagger_ui = enable_swagger_ui
            && (req.path() == "/swagger-ui" || req.path().starts_with("/swagger-ui/"));

        Box::pin(async move {
            let mut res = service.call(req).await?;
            apply_security_headers(res.headers_mut(), &request_id, enable_hsts, is_swagger_ui);
            Ok(res)
        })
    }
}
