use std::{
    collections::{HashMap, VecDeque, hash_map::RandomState},
    future::{Future, Ready, ready},
    hash::BuildHasher,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    rc::Rc,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use actix_web::{
    Error, HttpRequest,
    body::EitherBody,
    dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready},
    http::header::{HeaderName, HeaderValue},
};

use crate::{common::errors::AppError, config::settings::RateLimitSettings};

const CF_CONNECTING_IP_HEADER: &str = "cf-connecting-ip";
const X_FORWARDED_FOR_HEADER: &str = "x-forwarded-for";
const X_REAL_IP_HEADER: &str = "x-real-ip";
const RATE_LIMIT_SHARDS: usize = 16;
const MAX_TRACKED_KEYS_PER_SHARD: usize = 3_125; // 16 * 3,125 = 50,000 total tracked keys
const SWEEP_THRESHOLD_PER_SHARD: usize = 64;
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const SATURATION_SWEEP_COOLDOWN: Duration = Duration::from_secs(1);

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

struct ClientBucket {
    timestamps: VecDeque<Instant>,
    last_seq: u64,
}

impl ClientBucket {
    fn new(now: Instant, seq: u64) -> Self {
        let mut timestamps = VecDeque::new();
        timestamps.push_back(now);
        Self {
            timestamps,
            last_seq: seq,
        }
    }
}

struct RateLimitState {
    buckets: HashMap<String, ClientBucket>,
    touch_order: VecDeque<(String, u64)>,
    next_seq: u64,
    last_sweep: Instant,
}

const MAX_TOUCH_ORDER_SLACK: usize = MAX_TRACKED_KEYS_PER_SHARD * 2;
const MAX_EVICTION_PROBES: usize = 32;

impl RateLimitState {
    fn new() -> Self {
        Self {
            buckets: HashMap::new(),
            touch_order: VecDeque::new(),
            next_seq: 0,
            last_sweep: Instant::now(),
        }
    }

    fn compact_touch_order(&mut self) {
        let buckets = &self.buckets;
        self.touch_order
            .retain(|(k, seq)| buckets.get(k).is_some_and(|b| b.last_seq == *seq));
    }

    fn record_touch(&mut self, key: &str) -> u64 {
        if self.touch_order.len() >= MAX_TOUCH_ORDER_SLACK {
            // Compact before pushing the new entry (while buckets and touch_order are consistent)
            // so the newly recorded sequence is never dropped before the caller stores bucket.last_seq.
            self.compact_touch_order();
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.touch_order.push_back((key.to_string(), seq));
        seq
    }

    fn evict_one_lru(&mut self, max_requests: usize) {
        let mut deferred: Vec<(String, u64)> = Vec::new();
        let mut evicted = false;
        let mut live_checked = 0usize;

        while live_checked < MAX_EVICTION_PROBES {
            let Some((candidate_key, candidate_seq)) = self.touch_order.pop_front() else {
                break;
            };
            let Some(bucket) = self.buckets.get(&candidate_key) else {
                continue;
            };
            if bucket.last_seq != candidate_seq {
                // Superseded touch entry; discard without spending the live-probe budget.
                continue;
            }
            live_checked += 1;
            // Prefer evicting non-rate-limited buckets first so a flood cannot reset
            // actively throttled clients.
            if bucket.timestamps.len() < max_requests {
                self.buckets.remove(&candidate_key);
                evicted = true;
                break;
            }
            deferred.push((candidate_key, candidate_seq));
        }

        if !evicted {
            if let Some((oldest_limited_key, _)) = deferred.first() {
                self.buckets.remove(oldest_limited_key);
                deferred.remove(0);
            } else if let Some(any_key) = self.buckets.keys().next().cloned() {
                self.buckets.remove(&any_key);
            }
        }

        for entry in deferred.into_iter().rev() {
            self.touch_order.push_front(entry);
        }
    }

    fn sweep_stale(&mut self, now: Instant, window: Duration) {
        self.buckets.retain(|_, bucket| {
            while let Some(&front) = bucket.timestamps.front() {
                if now.duration_since(front) >= window {
                    bucket.timestamps.pop_front();
                } else {
                    break;
                }
            }
            !bucket.timestamps.is_empty()
        });
        self.compact_touch_order();
        self.last_sweep = now;
    }
}

static SHARD_HASHER: OnceLock<RandomState> = OnceLock::new();

fn shard_index(key: &str) -> usize {
    let state = SHARD_HASHER.get_or_init(RandomState::new);
    (state.hash_one(key) as usize) % RATE_LIMIT_SHARDS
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
                let mut guard = shards[idx].lock().unwrap_or_else(|e| e.into_inner());
                if guard.buckets.len() >= SWEEP_THRESHOLD_PER_SHARD
                    && now.duration_since(guard.last_sweep) >= SWEEP_INTERVAL
                {
                    guard.sweep_stale(now, window);
                }

                if !guard.buckets.contains_key(&client_key)
                    && guard.buckets.len() >= MAX_TRACKED_KEYS_PER_SHARD
                {
                    if now.duration_since(guard.last_sweep) >= SATURATION_SWEEP_COOLDOWN {
                        guard.sweep_stale(now, window);
                    }
                    if guard.buckets.len() >= MAX_TRACKED_KEYS_PER_SHARD {
                        guard.evict_one_lru(max_requests);
                    }
                    let seq = guard.record_touch(&client_key);
                    guard
                        .buckets
                        .insert(client_key, ClientBucket::new(now, seq));
                    None
                } else {
                    let retry_after = {
                        let bucket = guard.buckets.entry(client_key.clone()).or_insert_with(|| {
                            ClientBucket {
                                timestamps: VecDeque::new(),
                                last_seq: 0,
                            }
                        });
                        while let Some(&front) = bucket.timestamps.front() {
                            if now.duration_since(front) >= window {
                                bucket.timestamps.pop_front();
                            } else {
                                break;
                            }
                        }
                        if bucket.timestamps.len() >= max_requests {
                            let remaining = bucket
                                .timestamps
                                .front()
                                .map(|&oldest| window.saturating_sub(now.duration_since(oldest)))
                                .unwrap_or(window);
                            Some(remaining.as_secs().max(1))
                        } else {
                            bucket.timestamps.push_back(now);
                            None
                        }
                    };
                    // Only record touch-order updates on admitted requests so rejected 429 floods
                    // cannot churn touch_order.
                    if retry_after.is_none() {
                        let seq = guard.record_touch(&client_key);
                        if let Some(bucket) = guard.buckets.get_mut(&client_key) {
                            bucket.last_seq = seq;
                        }
                    }
                    retry_after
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
    let peer_ip = req.peer_addr().map(|addr| normalize_mapped_v4(addr.ip()));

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

    // Walk X-Forwarded-For from right to left using raw header bytes so non-ASCII bytes in an
    // untrusted left-hand prefix cannot drop the entire header or trigger a fallback to X-Real-IP.
    // Stop immediately if an unparseable or non-UTF8 hop is encountered.
    let mut xff_headers = req.headers().get_all(X_FORWARDED_FOR_HEADER).peekable();
    if xff_headers.peek().is_some() {
        let xff_tokens: Vec<&[u8]> = xff_headers
            .flat_map(|v| v.as_bytes().split(|&b| b == b','))
            .map(|slice| slice.trim_ascii())
            .filter(|slice| !slice.is_empty())
            .collect();

        let mut rightmost_valid: Option<IpAddr> = None;
        for token in xff_tokens.iter().rev() {
            let Some(ip) = std::str::from_utf8(token).ok().and_then(parse_ip_str) else {
                return peer_ip.or(rightmost_valid);
            };
            if rightmost_valid.is_none() {
                rightmost_valid = Some(ip);
            }
            if !proxy_trust.is_trusted_proxy(ip) {
                return Some(ip);
            }
        }
        // Every hop in X-Forwarded-For is a trusted/private IP (or the header was empty):
        // never fall through to X-Real-IP or the spoofable leftmost entry.
        return peer_ip.or(rightmost_valid);
    }

    let mut real_ip_headers = req.headers().get_all(X_REAL_IP_HEADER);
    if let Some(first) = real_ip_headers.next()
        && real_ip_headers.next().is_none()
        && let Some(x_real_ip) = first.to_str().ok().and_then(parse_ip_str)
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

    #[test]
    fn unparseable_xff_hop_stops_walk_instead_of_trusting_spoofed_left_entries() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .insert_header(("X-Forwarded-For", "203.0.113.99, unknown, 10.0.0.2"))
            .to_http_request();

        assert_eq!(
            extract_client_ip(&req, &proxy_config(true, false)).as_deref(),
            Some("10.0.0.5")
        );
    }

    #[test]
    fn ignores_duplicate_x_real_ip_headers() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .append_header(("X-Real-IP", "203.0.113.1"))
            .append_header(("X-Real-IP", "203.0.113.2"))
            .to_http_request();

        assert_eq!(
            extract_client_ip(&req, &proxy_config(true, false)).as_deref(),
            Some("10.0.0.5")
        );
    }

    #[test]
    fn non_ascii_or_empty_xff_never_falls_back_to_spoofed_x_real_ip() {
        // Non-ASCII client prefix with proxy-appended client IP resolves the rightmost untrusted IP.
        let with_proxy_hop = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .insert_header((
                HeaderName::from_static("x-forwarded-for"),
                HeaderValue::from_bytes(b"\x80, 198.51.100.55")
                    .unwrap_or_else(|_| HeaderValue::from_static("invalid")),
            ))
            .insert_header(("X-Real-IP", "203.0.113.99"))
            .to_http_request();
        assert_eq!(
            extract_client_ip(&with_proxy_hop, &proxy_config(true, false)).as_deref(),
            Some("198.51.100.55")
        );

        // Non-ASCII XFF without valid rightmost hop falls back to peer_ip, never X-Real-IP.
        let raw_non_ascii = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .insert_header((
                HeaderName::from_static("x-forwarded-for"),
                HeaderValue::from_bytes(b"\x80\xff")
                    .unwrap_or_else(|_| HeaderValue::from_static("invalid")),
            ))
            .insert_header(("X-Real-IP", "203.0.113.99"))
            .to_http_request();
        assert_eq!(
            extract_client_ip(&raw_non_ascii, &proxy_config(true, false)).as_deref(),
            Some("10.0.0.5")
        );

        // Empty XFF header still prevents falling through to spoofed X-Real-IP.
        let empty_xff = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 5], 44321)))
            .insert_header(("X-Forwarded-For", "   "))
            .insert_header(("X-Real-IP", "203.0.113.99"))
            .to_http_request();
        assert_eq!(
            extract_client_ip(&empty_xff, &proxy_config(true, false)).as_deref(),
            Some("10.0.0.5")
        );
    }

    #[test]
    fn touch_order_remains_bounded_and_eviction_preserves_rate_limited_clients() {
        let mut state = RateLimitState::new();
        let now = Instant::now();

        // Client A makes 1 request and remains at front of touch_order; Client B touches 10,000 times.
        let seq_a = state.record_touch("client-a");
        state
            .buckets
            .insert("client-a".to_string(), ClientBucket::new(now, seq_a));
        let seq_b0 = state.record_touch("client-b");
        state
            .buckets
            .insert("client-b".to_string(), ClientBucket::new(now, seq_b0));
        for _ in 0..10_000 {
            let seq = state.record_touch("client-b");
            if let Some(bucket) = state.buckets.get_mut("client-b") {
                bucket.last_seq = seq;
            }
        }
        assert!(
            state.touch_order.len() <= MAX_TOUCH_ORDER_SLACK,
            "touch_order grew beyond slack bound: {}",
            state.touch_order.len()
        );
        let latest_b_seq = state.buckets.get("client-b").map(|b| b.last_seq);
        assert!(
            state
                .touch_order
                .iter()
                .any(|(k, seq)| k == "client-b" && Some(*seq) == latest_b_seq),
            "most recent touch for client-b must remain present in touch_order after compaction"
        );

        // Even when >32 stale entries precede an actively limited client and a non-limited client,
        // evict_one_lru skips stale entries and evicts the non-limited client instead of the limited one.
        let mut evict_state = RateLimitState::new();
        let max_requests = 2;
        let seq_limited = evict_state.record_touch("limited");
        let mut limited_bucket = ClientBucket::new(now, seq_limited);
        limited_bucket.timestamps.push_back(now); // len == max_requests (actively limited)
        evict_state
            .buckets
            .insert("limited".to_string(), limited_bucket);

        // Push 40 stale touches for "churn" before inserting "idle"
        let seq_churn0 = evict_state.record_touch("churn");
        evict_state
            .buckets
            .insert("churn".to_string(), ClientBucket::new(now, seq_churn0));
        for _ in 0..40 {
            let seq = evict_state.record_touch("churn");
            if let Some(b) = evict_state.buckets.get_mut("churn") {
                b.last_seq = seq;
            }
        }
        let seq_idle = evict_state.record_touch("idle");
        evict_state
            .buckets
            .insert("idle".to_string(), ClientBucket::new(now, seq_idle));

        evict_state.evict_one_lru(max_requests);
        assert!(
            evict_state.buckets.contains_key("limited"),
            "actively rate-limited client must not be evicted before non-limited clients"
        );
        assert_eq!(evict_state.buckets.len(), 2);
    }
}
