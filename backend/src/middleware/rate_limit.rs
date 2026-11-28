use std::{
    collections::{HashMap, VecDeque, hash_map::DefaultHasher},
    future::{Future, Ready, ready},
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};

use actix_web::{
    Error, HttpRequest,
    body::EitherBody,
    dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready},
    http::header::{HeaderName, HeaderValue},
};
use tokio::sync::Mutex;

use crate::{common::errors::AppError, config::settings::RateLimitSettings};

const CF_CONNECTING_IP_HEADER: &str = "cf-connecting-ip";
const X_FORWARDED_FOR_HEADER: &str = "x-forwarded-for";
const X_REAL_IP_HEADER: &str = "x-real-ip";
const RATE_LIMIT_SHARDS: usize = 16;
const MAX_TRACKED_KEYS_PER_SHARD: usize = 3_125; // 16 * 3,125 = 50,000 total tracked keys
const SWEEP_THRESHOLD_PER_SHARD: usize = 64;
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl Cidr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip, prefix)) => (ip.trim(), Some(prefix.trim())),
            None => (trimmed, None),
        };

        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("Invalid IP/CIDR entry '{raw}'"))?;

        match ip {
            IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .map_err(|_| format!("Invalid IPv4 prefix length in '{raw}'"))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(format!("IPv4 prefix length out of range in '{raw}'"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .map_err(|_| format!("Invalid IPv6 prefix length in '{raw}'"))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(format!("IPv6 prefix length out of range in '{raw}'"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *network,
            (Self::V4 { network, mask }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| (u32::from(v4) & *mask) == *network),
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProxyTrustConfig {
    pub trust_proxy_headers: bool,
    pub trust_cf_connecting_ip: bool,
    pub trusted_proxy_cidrs: Arc<Vec<Cidr>>,
}

impl ProxyTrustConfig {
    pub fn from_settings(settings: &RateLimitSettings) -> Self {
        let parsed: Vec<Cidr> = settings
            .trusted_proxy_cidrs
            .iter()
            .filter_map(|raw| Cidr::parse(raw).ok())
            .collect();
        Self {
            trust_proxy_headers: settings.trust_proxy_headers,
            trust_cf_connecting_ip: settings.trust_cf_connecting_ip,
            trusted_proxy_cidrs: Arc::new(parsed),
        }
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxy_cidrs
            .iter()
            .any(|cidr| cidr.contains(ip))
    }
}

struct RateLimitState {
    buckets: HashMap<String, VecDeque<Instant>>,
    last_sweep: Instant,
}

impl RateLimitState {
    fn new() -> Self {
        Self {
            buckets: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }

    fn sweep_stale(&mut self, now: Instant, window: Duration) {
        self.buckets.retain(|_, timestamps| {
            while let Some(&front) = timestamps.front() {
                if now.duration_since(front) >= window {
                    timestamps.pop_front();
                } else {
                    break;
                }
            }
            !timestamps.is_empty()
        });
        self.last_sweep = now;
    }
}

fn shard_index(key: &str) -> usize {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    (hasher.finish() as usize) % RATE_LIMIT_SHARDS
}

#[derive(Clone)]
pub struct RateLimitMiddleware {
    enabled: bool,
    max_requests: u32,
    window: Duration,
    proxy_trust: ProxyTrustConfig,
    shards: Arc<Vec<Mutex<RateLimitState>>>,
}

impl RateLimitMiddleware {
    pub fn per_minute(enabled: bool, max_requests: u32, proxy_trust: ProxyTrustConfig) -> Self {
        let shards = (0..RATE_LIMIT_SHARDS)
            .map(|_| Mutex::new(RateLimitState::new()))
            .collect();
        Self {
            enabled,
            max_requests,
            window: Duration::from_secs(60),
            proxy_trust,
            shards: Arc::new(shards),
        }
    }

    /// Returns a middleware handle sharing the same cross-worker bucket store with updated flags.
    pub fn with_config(
        &self,
        enabled: bool,
        max_requests: u32,
        proxy_trust: ProxyTrustConfig,
    ) -> Self {
        Self {
            enabled,
            max_requests,
            window: self.window,
            proxy_trust,
            shards: Arc::clone(&self.shards),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for RateLimitMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = RateLimitMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(RateLimitMiddlewareService {
            service: Rc::new(service),
            enabled: self.enabled,
            max_requests: self.max_requests,
            window: self.window,
            proxy_trust: self.proxy_trust.clone(),
            shards: Arc::clone(&self.shards),
        }))
    }
}

pub struct RateLimitMiddlewareService<S> {
    service: Rc<S>,
    enabled: bool,
    max_requests: u32,
    window: Duration,
    proxy_trust: ProxyTrustConfig,
    shards: Arc<Vec<Mutex<RateLimitState>>>,
}

impl<S, B> Service<ServiceRequest> for RateLimitMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        if !self.enabled || self.max_requests == 0 {
            return Box::pin(async move {
                let res = service.call(req).await?;
                Ok(res.map_into_left_body())
            });
        }

        let max_requests = self.max_requests as usize;
        let window = self.window;
        let shards = Arc::clone(&self.shards);
        let client_key = extract_rate_limit_key(req.request(), &self.proxy_trust)
            .unwrap_or_else(|| "unknown".to_string());
        let idx = shard_index(&client_key);

        Box::pin(async move {
            let now = Instant::now();
            let retry_after_secs: Option<u64> = {
                let mut guard = shards[idx].lock().await;
                if guard.buckets.len() >= SWEEP_THRESHOLD_PER_SHARD
                    && now.duration_since(guard.last_sweep) >= SWEEP_INTERVAL
                {
                    guard.sweep_stale(now, window);
                }

                if !guard.buckets.contains_key(&client_key)
                    && guard.buckets.len() >= MAX_TRACKED_KEYS_PER_SHARD
                {
                    guard.sweep_stale(now, window);
                    if guard.buckets.len() >= MAX_TRACKED_KEYS_PER_SHARD {
                        // Evict the least-recently-active key in this shard so a flood cannot deny service to new IPs.
                        if let Some(oldest_key) = guard
                            .buckets
                            .iter()
                            .min_by_key(|(_, dq)| dq.back().copied())
                            .map(|(k, _)| k.clone())
                        {
                            guard.buckets.remove(&oldest_key);
                        }
                    }
                    let timestamps = guard.buckets.entry(client_key).or_default();
                    timestamps.push_back(now);
                    None
                } else {
                    let timestamps = guard.buckets.entry(client_key).or_default();
                    while let Some(&front) = timestamps.front() {
                        if now.duration_since(front) >= window {
                            timestamps.pop_front();
                        } else {
                            break;
                        }
                    }
                    if timestamps.len() >= max_requests {
                        let remaining = timestamps
                            .front()
                            .map(|&oldest| window.saturating_sub(now.duration_since(oldest)))
                            .unwrap_or(window);
                        Some(remaining.as_secs().max(1))
                    } else {
                        timestamps.push_back(now);
                        None
                    }
                }
            };

            if let Some(retry_after) = retry_after_secs {
                let err =
                    AppError::too_many_requests("Too many requests; please wait before retrying");
                let mut res = req.error_response(err);
                if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                    res.headers_mut()
                        .insert(HeaderName::from_static("retry-after"), val);
                }
                return Ok(res.map_into_right_body());
            }

            let res = service.call(req).await?;
            Ok(res.map_into_left_body())
        })
    }
}

/// Extracts the caller's IP address for audit logging and session metadata.
///
/// When `proxy_trust.trust_proxy_headers` is `true`, forwarded headers are only honored
/// if the direct socket peer address belongs to `trusted_proxy_cidrs` (or is absent in
/// in-memory unit tests). `CF-Connecting-IP` is honored only when `trust_cf_connecting_ip`
/// is explicitly enabled. `X-Forwarded-For` is walked right-to-left skipping trusted proxy
/// hops so clients cannot spoof the leftmost entry.
pub fn extract_client_ip(req: &HttpRequest, proxy_trust: &ProxyTrustConfig) -> Option<String> {
    extract_client_ip_addr(req, proxy_trust).map(|ip| ip.to_string())
}

/// Extracts the normalized client key for rate limiting.
/// IPv6 addresses are masked to `/64` prefixes so clients cannot rotate `/128` host bits.
pub fn extract_rate_limit_key(req: &HttpRequest, proxy_trust: &ProxyTrustConfig) -> Option<String> {
    extract_client_ip_addr(req, proxy_trust).map(normalize_rate_limit_ip)
}

fn normalize_rate_limit_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let prefix_mask: u128 = u128::MAX << 64;
            let network = Ipv6Addr::from(u128::from(v6) & prefix_mask);
            format!("{network}/64")
        }
    }
}

fn extract_client_ip_addr(req: &HttpRequest, proxy_trust: &ProxyTrustConfig) -> Option<IpAddr> {
    let peer_ip = req.peer_addr().map(|addr| addr.ip());

    if !proxy_trust.trust_proxy_headers {
        return peer_ip;
    }

    // When a real socket peer address is present, require it to be in trusted_proxy_cidrs
    // before honoring any client-supplied proxy headers.
    if let Some(peer) = peer_ip
        && !proxy_trust.is_trusted_proxy(peer)
    {
        return Some(peer);
    }

    if proxy_trust.trust_cf_connecting_ip {
        let mut cf_headers = req.headers().get_all(CF_CONNECTING_IP_HEADER);
        if let Some(first) = cf_headers.next()
            && cf_headers.next().is_none()
            && let Some(cf_ip) = first.to_str().ok().and_then(parse_ip_str)
        {
            return Some(cf_ip);
        }
    }

    // Walk X-Forwarded-For from right to left, peeling off trusted proxy hops to pick
    // the nearest untrusted client IP appended by our proxy chain.
    let xff_ips: Vec<IpAddr> = req
        .headers()
        .get_all(X_FORWARDED_FOR_HEADER)
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(parse_ip_str)
        .collect();

    if !xff_ips.is_empty() {
        for &ip in xff_ips.iter().rev() {
            if !proxy_trust.is_trusted_proxy(ip) {
                return Some(ip);
            }
        }
        // Every hop in X-Forwarded-For is a trusted/private IP: do NOT fall back to the
        // attacker-spoofable leftmost entry; use the direct socket peer (or rightmost hop in tests).
        return peer_ip.or_else(|| xff_ips.last().copied());
    }

    if let Some(x_real_ip) = req
        .headers()
        .get(X_REAL_IP_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_ip_str)
    {
        return Some(x_real_ip);
    }

    peer_ip
}

fn parse_ip_str(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(normalize_mapped_v4(ip));
    }
    trimmed
        .parse::<SocketAddr>()
        .ok()
        .map(|sa| normalize_mapped_v4(sa.ip()))
}

fn normalize_mapped_v4(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(v6), |v4: Ipv4Addr| IpAddr::V4(v4)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[cfg(test)]
mod tests {
    use actix_web::test::TestRequest;

    use super::*;

    fn proxy_config(trust_headers: bool, trust_cf: bool) -> ProxyTrustConfig {
        let mut settings = RateLimitSettings {
            enabled: true,
            auth_requests_per_minute: 30,
            api_requests_per_minute: 300,
            trust_proxy_headers: trust_headers,
            trust_cf_connecting_ip: trust_cf,
            trusted_proxy_cidrs: vec![
                "127.0.0.1/32".to_string(),
                "::1/128".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
        };
        if !trust_headers {
            settings.trust_cf_connecting_ip = false;
        }
        ProxyTrustConfig::from_settings(&settings)
    }

    #[test]
    fn prefers_cf_connecting_ip_when_explicitly_trusted() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .insert_header(("CF-Connecting-IP", "203.0.113.42"))
            .insert_header(("X-Forwarded-For", "10.0.3.13"))
            .to_http_request();

        assert_eq!(
            extract_client_ip(&req, &proxy_config(true, true)).as_deref(),
            Some("203.0.113.42")
        );
    }

    #[test]
    fn ignores_cf_connecting_ip_when_not_explicitly_enabled() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .insert_header(("CF-Connecting-IP", "203.0.113.42"))
            .insert_header(("X-Forwarded-For", "198.51.100.7, 10.0.3.13"))
            .to_http_request();

        assert_eq!(
            extract_client_ip(&req, &proxy_config(true, false)).as_deref(),
            Some("198.51.100.7")
        );
    }

    #[test]
    fn walks_x_forwarded_for_right_to_left_ignoring_spoofed_leftmost_ip() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .insert_header(("X-Forwarded-For", "1.2.3.4, 198.51.100.77, 10.0.3.13"))
            .to_http_request();

        assert_eq!(
            extract_client_ip(&req, &proxy_config(true, false)).as_deref(),
            Some("198.51.100.77")
        );
    }

    #[test]
    fn ignores_proxy_headers_from_untrusted_peer_addr() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([198, 51, 100, 99], 12345)))
            .insert_header(("CF-Connecting-IP", "203.0.113.42"))
            .insert_header(("X-Forwarded-For", "203.0.113.42"))
            .to_http_request();

        assert_eq!(
            extract_client_ip(&req, &proxy_config(true, true)).as_deref(),
            Some("198.51.100.99")
        );
    }

    #[test]
    fn ignores_invalid_cf_connecting_ip_and_falls_back_to_forwarded_for() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .insert_header(("CF-Connecting-IP", "not-an-ip"))
            .insert_header(("X-Forwarded-For", "198.51.100.7"))
            .to_http_request();

        assert_eq!(
            extract_client_ip(&req, &proxy_config(true, true)).as_deref(),
            Some("198.51.100.7")
        );
    }

    #[test]
    fn ignores_proxy_headers_when_untrusted() {
        let req = TestRequest::default()
            .insert_header(("CF-Connecting-IP", "203.0.113.42"))
            .insert_header(("X-Forwarded-For", "198.51.100.7"))
            .to_http_request();

        assert_eq!(extract_client_ip(&req, &proxy_config(false, false)), None);
    }

    #[test]
    fn normalizes_ipv6_rate_limit_keys_to_64_prefix() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .insert_header(("X-Forwarded-For", "2001:db8:abcd:12::dead:beef"))
            .to_http_request();

        let cfg = proxy_config(true, false);
        assert_eq!(
            extract_client_ip(&req, &cfg).as_deref(),
            Some("2001:db8:abcd:12::dead:beef")
        );
        assert_eq!(
            extract_rate_limit_key(&req, &cfg).as_deref(),
            Some("2001:db8:abcd:12::/64")
        );
    }

    #[test]
    fn ignores_duplicate_cf_connecting_ip_headers() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .append_header(("CF-Connecting-IP", "203.0.113.1"))
            .append_header(("CF-Connecting-IP", "203.0.113.2"))
            .insert_header(("X-Forwarded-For", "198.51.100.88, 10.0.0.5"))
            .to_http_request();

        assert_eq!(
            extract_client_ip(&req, &proxy_config(true, true)).as_deref(),
            Some("198.51.100.88")
        );
    }

    #[test]
    fn all_trusted_xff_hops_fall_back_to_peer_ip_not_spoofed_leftmost() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .insert_header(("X-Forwarded-For", "10.99.99.99, 10.0.0.2"))
            .to_http_request();

        assert_eq!(
            extract_client_ip(&req, &proxy_config(true, false)).as_deref(),
            Some("10.0.0.5")
        );
    }
}
