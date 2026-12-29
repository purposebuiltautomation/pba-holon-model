// SPDX-License-Identifier: Apache-2.0
//! PBA Holon Kernel MVP v0.1-alpha ("The Bag") -- HTTP Server, MCP Endpoint, Security Middleware, and Healthcheck CLI.

mod crypto;
mod kernel;
mod mcp;
mod policy;
mod redact;
mod sandbox;
mod store;
mod types;
mod ui;

use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use kernel::{HolonKernel, InvokeOutcome};
use mcp::{handle_mcp, JsonRpcRequest};
use sandbox::WasmSandbox;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use store::StateStore;
use tokio::sync::Semaphore;
use tower::ServiceExt;
use types::{
    is_valid_tenant_id, ApproveDraftRequest, InvokeRequest, DEFAULT_GLOBAL_RATE_LIMIT_PER_MIN,
    DEFAULT_MAX_DEMO_RECEIPTS, DEFAULT_RATE_LIMIT_PER_MIN,
    DEFAULT_SANDBOX_GLOBAL_RATE_LIMIT_PER_MIN,
};
use ui::UiConfig;
use crypto::ReceiptSigner;

const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
const MAX_RATE_LIMIT_BUCKETS: usize = 4096;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_IN_FLIGHT_REQUESTS: usize = 64;
const MAX_CONCURRENT_CONNECTIONS: usize = 128;

#[derive(Clone)]
struct AppState {
    kernel: Arc<HolonKernel>,
    security: Arc<HttpSecurityConfig>,
    ui_config: Arc<UiConfig>,
}

enum SingleHeader<'a> {
    Absent,
    Present(&'a str),
    Invalid,
}

fn get_single_header<'a>(headers: &'a HeaderMap, name: &str) -> SingleHeader<'a> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return SingleHeader::Absent;
    };
    if iter.next().is_some() {
        return SingleHeader::Invalid;
    }
    match first.to_str() {
        Ok(s) => SingleHeader::Present(s.trim()),
        Err(_) => SingleHeader::Invalid,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('*') {
            return Err(format!("invalid PBA_TRUSTED_PROXIES entry '{trimmed}'"));
        }
        if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_str
                .trim()
                .parse()
                .map_err(|_| format!("invalid IP in CIDR '{trimmed}'"))?;
            let prefix: u32 = prefix_str
                .trim()
                .parse()
                .map_err(|_| format!("invalid prefix length in CIDR '{trimmed}'"))?;
            if prefix == 0 {
                return Err(format!(
                    "wildcard CIDR '{trimmed}' is forbidden in PBA_TRUSTED_PROXIES"
                ));
            }
            match canonical_ip(ip) {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("invalid IPv4 CIDR prefix '{trimmed}'"));
                    }
                    let mask = u32::MAX << (32 - prefix);
                    Ok(Self::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("invalid IPv6 CIDR prefix '{trimmed}'"));
                    }
                    let mask = u128::MAX << (128 - prefix);
                    Ok(Self::V6 {
                        network: u128::from(v6) & mask,
                        mask,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| format!("invalid IP in PBA_TRUSTED_PROXIES '{trimmed}'"))?;
            match canonical_ip(ip) {
                IpAddr::V4(v4) => Ok(Self::V4 {
                    network: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Ok(Self::V6 {
                    network: u128::from(v6),
                    mask: u128::MAX,
                }),
            }
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (*self, canonical_ip(ip)) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// B2: Normalize IPv6 client addresses to their `/64` prefix so attackers cannot bypass
/// per-IP rate limits by rotating interface identifiers within a single `/64` allocation.
fn rate_limit_key(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let prefix_bits = u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000u128;
            IpAddr::V6(Ipv6Addr::from(prefix_bits))
        }
    }
}

/// W5: Strictly parse a Host/authority header into its normalized lowercase hostname
/// (keeping brackets for IPv6), rejecting trailing suffixes after `]` (`[::1]evil.example`),
/// empty trailing colons (`sandbox.example:`), invalid ports, or multiple colons.
fn parse_host_header(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 260
        || trimmed.contains('*')
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }

    if trimmed.starts_with('[') {
        let close = trimmed.find(']')?;
        let inner = &trimmed[1..close];
        if inner.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let rest = &trimmed[close + 1..];
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':')?;
            if port_str.is_empty()
                || port_str.len() > 5
                || port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none()
            {
                return None;
            }
        }
        return Some(format!("[{}]", inner.to_ascii_lowercase()));
    }

    let (host_part, port_opt) = match trimmed.split_once(':') {
        Some((h, rest)) => {
            if rest.contains(':') {
                return None;
            }
            (h, Some(rest))
        }
        None => (trimmed, None),
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.len() > 5
            || port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none()
        {
            return None;
        }
    }

    let host_lower = host_part.to_ascii_lowercase();
    if !is_valid_hostname(&host_lower) {
        return None;
    }
    Some(host_lower)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedOrigin {
    scheme: String,
    host: String,
    origin: String,
}

fn parse_origin(raw: &str) -> Result<ParsedOrigin, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.contains('*')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(format!("invalid origin '{raw}'"));
    }
    let (scheme, authority) = if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(format!("origin '{raw}' must use http:// or https://"));
    };
    if authority.is_empty() || authority.contains('/') {
        return Err(format!("origin '{raw}' must not contain a path"));
    }
    let Some(host) = parse_host_header(authority) else {
        return Err(format!("origin '{raw}' contains invalid host/port"));
    };
    Ok(ParsedOrigin {
        scheme: scheme.to_string(),
        host,
        origin: format!("{scheme}://{}", authority.to_ascii_lowercase()),
    })
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.contains('*') || host.contains(':') {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn is_loopback_host(hostname: &str) -> bool {
    matches!(hostname, "localhost" | "127.0.0.1" | "[::1]")
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last_refill: now,
            last_seen: now,
        }
    }

    fn take(&mut self, capacity: f64, refill_per_sec: f64, now: Instant) -> Result<(), u64> {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
        self.last_refill = now;
        self.last_seen = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let wait = ((1.0 - self.tokens) / refill_per_sec).ceil().max(1.0) as u64;
            Err(wait)
        }
    }
}

struct GlobalRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    bucket: Mutex<TokenBucket>,
}

impl GlobalRateLimiter {
    fn new(requests_per_min: u32) -> Self {
        let cap = requests_per_min.max(1) as f64;
        Self {
            capacity: cap,
            refill_per_sec: cap / 60.0,
            bucket: Mutex::new(TokenBucket::new(cap, Instant::now())),
        }
    }

    fn check(&self) -> Result<(), u64> {
        let mut guard = match self.bucket.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.take(self.capacity, self.refill_per_sec, Instant::now())
    }
}

struct IpRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    max_entries: usize,
    buckets: Mutex<HashMap<IpAddr, TokenBucket>>,
}

impl IpRateLimiter {
    fn new(requests_per_min: u32, max_entries: usize) -> Self {
        let cap = requests_per_min.max(1) as f64;
        Self {
            capacity: cap,
            refill_per_sec: cap / 60.0,
            max_entries: max_entries.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn check(&self, raw_ip: IpAddr) -> Result<(), u64> {
        let ip = rate_limit_key(raw_ip);
        let now = Instant::now();
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if !map.contains_key(&ip) && map.len() >= self.max_entries {
            map.retain(|_, b| now.saturating_duration_since(b.last_seen) < Duration::from_secs(120));

            if map.len() >= self.max_entries {
                let to_evict = (self.max_entries / 16).max(1);
                let mut candidates: Vec<(IpAddr, bool, Instant)> = map
                    .iter()
                    .map(|(k, b)| {
                        let elapsed = now.saturating_duration_since(b.last_refill).as_secs_f64();
                        let refilled = (b.tokens + elapsed * self.refill_per_sec).min(self.capacity);
                        let is_idle = refilled >= self.capacity * 0.9;
                        (*k, is_idle, b.last_seen)
                    })
                    .collect();
                candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
                for (victim, _, _) in candidates.into_iter().take(to_evict) {
                    map.remove(&victim);
                }
            }
        }

        let bucket = map
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(self.capacity, now));
        bucket.take(self.capacity, self.refill_per_sec, now)
    }

    #[cfg(test)]
    fn tracked_len(&self) -> usize {
        self.buckets.lock().map(|m| m.len()).unwrap_or(0)
    }
}

struct HttpSecurityConfig {
    public_origin: Option<ParsedOrigin>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    trusted_proxies: Vec<IpCidr>,
    trust_cf_connecting_ip: bool,
    base_path: String,
    mutation_limiter: Arc<IpRateLimiter>,
    read_limiter: Arc<IpRateLimiter>,
    global_mutation_limiter: Arc<GlobalRateLimiter>,
    global_read_limiter: Arc<GlobalRateLimiter>,
    in_flight_semaphore: Arc<Semaphore>,
}

impl HttpSecurityConfig {
    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        public_origin_raw: Option<&str>,
        allowed_hosts_raw: Option<&str>,
        allowed_origins_raw: Option<&str>,
        trusted_proxies_raw: Option<&str>,
        trust_cf_connecting_ip: bool,
        base_path: String,
        mutation_rpm: u32,
        global_mutation_rpm: u32,
    ) -> Result<Self, String> {
        let mut allowed_hosts = Vec::new();
        let mut allowed_origins = Vec::new();

        let public_origin = match public_origin_raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let parsed = parse_origin(raw)?;
                allowed_hosts.push(parsed.host.clone());
                allowed_origins.push(parsed.origin.clone());
                Some(parsed)
            }
            None => None,
        };

        if let Some(raw_hosts) = allowed_hosts_raw {
            for item in raw_hosts.split(',') {
                let candidate = item.trim();
                if candidate.is_empty() {
                    continue;
                }
                if candidate.contains('*') {
                    return Err("wildcard '*' is forbidden in PBA_ALLOWED_HOSTS".to_string());
                }
                let Some(host) = parse_host_header(candidate) else {
                    return Err(format!("invalid hostname '{item}' in PBA_ALLOWED_HOSTS"));
                };
                if !allowed_hosts.contains(&host) {
                    allowed_hosts.push(host);
                }
            }
        }

        if let Some(raw_origins) = allowed_origins_raw {
            for item in raw_origins.split(',') {
                let candidate = item.trim();
                if candidate.is_empty() {
                    continue;
                }
                if candidate.contains('*') {
                    return Err("wildcard '*' is forbidden in PBA_ALLOWED_ORIGINS".to_string());
                }
                let parsed = parse_origin(candidate)?;
                if !allowed_origins.contains(&parsed.origin) {
                    allowed_origins.push(parsed.origin);
                }
                if !allowed_hosts.contains(&parsed.host) {
                    allowed_hosts.push(parsed.host);
                }
            }
        }

        let mut trusted_proxies = Vec::new();
        if let Some(raw_proxies) = trusted_proxies_raw {
            for item in raw_proxies.split(',') {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                trusted_proxies.push(IpCidr::parse(trimmed)?);
            }
        }

        let clamped_rpm = mutation_rpm.clamp(1, 600);
        let read_rpm = clamped_rpm.saturating_mul(6).min(3600);
        let clamped_global = global_mutation_rpm.clamp(1, 6000);
        let global_read = clamped_global.saturating_mul(6).min(36_000);
        Ok(Self {
            public_origin,
            allowed_hosts,
            allowed_origins,
            trusted_proxies,
            trust_cf_connecting_ip,
            base_path,
            mutation_limiter: Arc::new(IpRateLimiter::new(clamped_rpm, MAX_RATE_LIMIT_BUCKETS)),
            read_limiter: Arc::new(IpRateLimiter::new(read_rpm, MAX_RATE_LIMIT_BUCKETS)),
            global_mutation_limiter: Arc::new(GlobalRateLimiter::new(clamped_global)),
            global_read_limiter: Arc::new(GlobalRateLimiter::new(global_read)),
            in_flight_semaphore: Arc::new(Semaphore::new(MAX_IN_FLIGHT_REQUESTS)),
        })
    }

    fn from_env(base_path: String, public_sandbox: bool) -> Result<Self, String> {
        let public_origin = std::env::var("PBA_PUBLIC_ORIGIN").ok();
        let allowed_hosts = std::env::var("PBA_ALLOWED_HOSTS").ok();
        let allowed_origins = std::env::var("PBA_ALLOWED_ORIGINS").ok();
        let trusted_proxies = std::env::var("PBA_TRUSTED_PROXIES").ok();
        let trust_cf = HolonKernel::env_flag("PBA_TRUST_CF_CONNECTING_IP");
        let rpm: u32 = std::env::var("PBA_RATE_LIMIT_PER_MIN")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(DEFAULT_RATE_LIMIT_PER_MIN);
        let default_global = if public_sandbox {
            DEFAULT_SANDBOX_GLOBAL_RATE_LIMIT_PER_MIN
        } else {
            DEFAULT_GLOBAL_RATE_LIMIT_PER_MIN
        };
        let global_rpm: u32 = std::env::var("PBA_GLOBAL_RATE_LIMIT_PER_MIN")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(default_global);
        Self::from_parts(
            public_origin.as_deref(),
            allowed_hosts.as_deref(),
            allowed_origins.as_deref(),
            trusted_proxies.as_deref(),
            trust_cf,
            base_path,
            rpm,
            global_rpm,
        )
    }

    /// B3 + W5: Validate Host header strictly.
    /// - When `PBA_PUBLIC_ORIGIN` or `PBA_ALLOWED_HOSTS` is configured (public deployment),
    ///   loopback hosts (`localhost`/`127.0.0.1`/`[::1]`) are allowed implicitly ONLY when
    ///   `peer_ip.is_loopback()` (e.g. local `--healthcheck`), never from remote/proxy peers.
    /// - When neither is configured (local standalone `docker/podman run -p 127.0.0.1:8080:8080`),
    ///   loopback hosts are allowed so container bridge/NAT port-forwarding works out of the box.
    fn validate_host(&self, host_header: &str, peer_ip: IpAddr) -> Option<String> {
        let hostname = parse_host_header(host_header)?;
        if is_loopback_host(&hostname) {
            let local_only_mode = self.public_origin.is_none() && self.allowed_hosts.is_empty();
            if local_only_mode
                || canonical_ip(peer_ip).is_loopback()
                || self.allowed_hosts.iter().any(|h| h == &hostname)
            {
                return Some(hostname);
            }
            return None;
        }
        if self.allowed_hosts.iter().any(|h| h == &hostname) {
            Some(hostname)
        } else {
            None
        }
    }

    /// B3: Enforce strict Origin allowlist; loopback Origin is allowed ONLY when
    /// `public_origin.is_none()` OR for a direct non-proxied loopback caller hitting a loopback Host.
    fn is_allowed_origin(
        &self,
        origin: &str,
        peer_ip: IpAddr,
        from_trusted_proxy: bool,
        req_host: &str,
    ) -> bool {
        let Ok(parsed) = parse_origin(origin) else {
            return false;
        };
        if self
            .allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&parsed.origin))
        {
            return true;
        }
        if is_loopback_host(&parsed.host) {
            if self.public_origin.is_none() {
                return true;
            }
            return !from_trusted_proxy
                && canonical_ip(peer_ip).is_loopback()
                && is_loopback_host(req_host);
        }
        if let Some(pub_orig) = &self.public_origin {
            if parsed.host == pub_orig.host {
                return false;
            }
        }
        parsed.scheme == "https" && self.allowed_hosts.iter().any(|h| h == &parsed.host)
    }

    fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|cidr| cidr.contains(ip))
    }

    /// B3: Extract real client IP only from trusted proxies:
    /// - `CF-Connecting-IP` honored ONLY when `PBA_TRUST_CF_CONNECTING_IP=true` AND a single valid IP header exists.
    /// - `X-Forwarded-For` walks all headers in reverse (last header first, right-to-left tokens),
    ///   immediately falling back to `peer` on any non-UTF-8 header or unparseable token.
    fn extract_client_ip(&self, peer_ip: IpAddr, headers: &HeaderMap) -> (IpAddr, bool) {
        let peer = canonical_ip(peer_ip);
        if !self.is_trusted_proxy(peer) {
            return (peer, false);
        }

        if self.trust_cf_connecting_ip {
            match get_single_header(headers, "cf-connecting-ip") {
                SingleHeader::Present(cf_val) => {
                    if let Ok(ip) = cf_val.parse::<IpAddr>() {
                        return (canonical_ip(ip), true);
                    }
                    return (peer, true);
                }
                SingleHeader::Invalid => {
                    // Duplicate or non-UTF-8 CF-Connecting-IP -> fail safe to peer IP
                    return (peer, true);
                }
                SingleHeader::Absent => {}
            }
        }

        let xff_headers: Vec<&HeaderValue> = headers.get_all("x-forwarded-for").iter().collect();
        if !xff_headers.is_empty() {
            for hdr in xff_headers.into_iter().rev() {
                let Ok(xff_str) = hdr.to_str() else {
                    return (peer, true);
                };
                for raw_tok in xff_str.rsplit(',') {
                    let tok = raw_tok.trim();
                    let Ok(ip) = tok.parse::<IpAddr>() else {
                        return (peer, true);
                    };
                    let canon = canonical_ip(ip);
                    if !self.is_trusted_proxy(canon) {
                        return (canon, true);
                    }
                }
            }
        }
        (peer, true)
    }
}

#[derive(Debug, Deserialize)]
struct TenantQuery {
    #[serde(default)]
    tenant_id: String,
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    30
}

fn mount_routes(router: Router<AppState>, prefix: &str) -> Router<AppState> {
    let root = if prefix.is_empty() {
        "/".to_string()
    } else {
        format!("{prefix}/")
    };
    router
        .route(&root, get(get_workbench))
        .route(&format!("{prefix}/healthz"), get(get_healthz))
        .route(&format!("{prefix}/api/invoke"), post(post_invoke))
        .route(&format!("{prefix}/api/drafts"), get(get_drafts))
        .route(
            &format!("{prefix}/api/drafts/:draft_id/artifact"),
            get(get_draft_artifact),
        )
        .route(
            &format!("{prefix}/api/drafts/:draft_id/approve"),
            post(post_approve_draft),
        )
        .route(&format!("{prefix}/api/ledger"), get(get_ledger))
        .route(&format!("{prefix}/mcp"), post(post_mcp))
}

fn build_router(state: AppState) -> Router {
    let base_path = state.ui_config.base_path.clone();
    let mut router = mount_routes(Router::new(), "");
    if !base_path.is_empty() {
        router = mount_routes(router, &base_path);
    }
    router
        .with_state(state.clone())
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state,
            security_guard_middleware,
        ))
}

fn apply_default_security_headers(headers: &mut HeaderMap) {
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| {
            HeaderValue::from_static(
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
        });
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    headers
        .entry(header::X_FRAME_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert_with(|| HeaderValue::from_static("no-store"));
    headers
        .entry(HeaderName::from_static("permissions-policy"))
        .or_insert_with(|| {
            HeaderValue::from_static(
                "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()",
            )
        });
}

fn json_error_response(status: StatusCode, payload: serde_json::Value) -> Response {
    let mut resp = (status, Json(payload)).into_response();
    apply_default_security_headers(resp.headers_mut());
    resp
}

fn retry_after_response(status: StatusCode, code: &str, retry_after: u64) -> Response {
    let mut resp = json_error_response(
        status,
        json!({
            "error": code,
            "retry_after_seconds": retry_after
        }),
    );
    if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

/// B2 + B3 + B6 + W3 + W5 + W7 Security Guard Middleware:
/// 1. Bound global in-flight concurrency (`64` -> `503` + `Retry-After: 2`)
/// 2. Enforce strict single `Host` allowlist (`421`, loopback Host only for loopback peers)
/// 3. Resolve client IP from trusted proxies (`PBA_TRUST_CF_CONNECTING_IP` opt-in + reverse `XFF`)
/// 4. Enforce per-IP/per-`/64` AND global aggregate rate limits (exempt `/healthz` ONLY for direct loopback peers)
/// 5. Canonical redirect `GET <base_path>` -> `<base_path>/` (`308`)
/// 6. Fail-closed `Sec-Fetch-Site`, `Origin`, and `X-Forwarded-Proto` (`get_all`, no duplicates/non-UTF-8) on `POST`
/// 7. Enforce `15s` request timeout (`504`) and strict security headers on every response.
async fn security_guard_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let security = &state.security;
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    // 1. In-flight concurrency cap (W3)
    let Ok(_in_flight_permit) = security.in_flight_semaphore.clone().try_acquire_owned() else {
        return retry_after_response(StatusCode::SERVICE_UNAVAILABLE, "SERVER_BUSY", 2);
    };

    // 2. Peer IP and strict single Host header allowlist (B3/W5)
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    let req_host = match get_single_header(req.headers(), "host") {
        SingleHeader::Absent => {
            return json_error_response(
                StatusCode::MISDIRECTED_REQUEST,
                json!({ "error": "DENY_MISSING_HOST_HEADER" }),
            );
        }
        SingleHeader::Invalid => {
            return json_error_response(
                StatusCode::MISDIRECTED_REQUEST,
                json!({ "error": "DENY_UNTRUSTED_HOST" }),
            );
        }
        SingleHeader::Present(host_val) => match security.validate_host(host_val, peer_ip) {
            Some(h) => h,
            None => {
                return json_error_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    json!({ "error": "DENY_UNTRUSTED_HOST" }),
                );
            }
        },
    };

    let (client_ip, from_trusted_proxy) = security.extract_client_ip(peer_ip, req.headers());

    // 3. Per-IP/per-/64 + Global aggregate rate limiting (B2 + W3)
    // Only exempt direct loopback readiness probes hitting `/healthz`.
    let is_loopback_healthz = method == Method::GET
        && path == "/healthz"
        && !from_trusted_proxy
        && canonical_ip(peer_ip).is_loopback();
    if !is_loopback_healthz {
        if method == Method::POST {
            if let Err(wait) = security.mutation_limiter.check(client_ip) {
                return retry_after_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMIT_EXCEEDED",
                    wait,
                );
            }
            if let Err(wait) = security.global_mutation_limiter.check() {
                return retry_after_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMIT_EXCEEDED",
                    wait,
                );
            }
        } else {
            if let Err(wait) = security.read_limiter.check(client_ip) {
                return retry_after_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMIT_EXCEEDED",
                    wait,
                );
            }
            if let Err(wait) = security.global_read_limiter.check() {
                return retry_after_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMIT_EXCEEDED",
                    wait,
                );
            }
        }
    }

    // 4. Canonical trailing slash redirect for mounted base_path (e.g. GET /holon -> /holon/)
    if !security.base_path.is_empty() && method == Method::GET && path == security.base_path {
        let mut resp = Redirect::permanent(&format!("{}/", security.base_path)).into_response();
        apply_default_security_headers(resp.headers_mut());
        return resp;
    }

    // 5. Fail-closed Sec-Fetch-Site, Origin, and HTTPS proxy-proto guards on POST (B3)
    if method == Method::POST {
        match get_single_header(req.headers(), "sec-fetch-site") {
            SingleHeader::Absent => {}
            SingleHeader::Invalid => {
                return json_error_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "DENY_CROSS_SITE_REQUEST" }),
                );
            }
            SingleHeader::Present(sfs) => {
                let sfs_lower = sfs.to_ascii_lowercase();
                if sfs_lower != "same-origin" && sfs_lower != "none" {
                    return json_error_response(
                        StatusCode::FORBIDDEN,
                        json!({ "error": "DENY_CROSS_SITE_REQUEST" }),
                    );
                }
            }
        }

        match get_single_header(req.headers(), "origin") {
            SingleHeader::Absent => {}
            SingleHeader::Invalid => {
                return json_error_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "DENY_UNTRUSTED_ORIGIN" }),
                );
            }
            SingleHeader::Present(origin) => {
                if !security.is_allowed_origin(origin, peer_ip, from_trusted_proxy, &req_host) {
                    return json_error_response(
                        StatusCode::FORBIDDEN,
                        json!({ "error": "DENY_UNTRUSTED_ORIGIN" }),
                    );
                }
            }
        }

        if let Some(pub_orig) = &security.public_origin {
            if pub_orig.scheme == "https" && !is_loopback_host(&req_host) {
                if !from_trusted_proxy {
                    return json_error_response(
                        StatusCode::FORBIDDEN,
                        json!({ "error": "DENY_UNTRUSTED_PROXY_BYPASS" }),
                    );
                }
                match get_single_header(req.headers(), "x-forwarded-proto") {
                    SingleHeader::Present(xfp) if xfp.eq_ignore_ascii_case("https") => {}
                    _ => {
                        return json_error_response(
                            StatusCode::FORBIDDEN,
                            json!({ "error": "DENY_INSECURE_TRANSPORT" }),
                        );
                    }
                }
            }
        }
    }

    // 6. Bounded request execution timeout (W3)
    let mut resp = match tokio::time::timeout(HTTP_REQUEST_TIMEOUT, next.run(req)).await {
        Ok(r) => r,
        Err(_) => {
            return json_error_response(
                StatusCode::GATEWAY_TIMEOUT,
                json!({ "error": "REQUEST_TIMEOUT" }),
            );
        }
    };
    apply_default_security_headers(resp.headers_mut());
    resp
}

fn extract_tenant_header(headers: &HeaderMap) -> Result<Option<String>, Response> {
    match get_single_header(headers, "x-pba-tenant") {
        SingleHeader::Absent => Ok(None),
        SingleHeader::Invalid => Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "DENY_INVALID_TENANT_HEADER" })),
        )
            .into_response()),
        SingleHeader::Present(s) => {
            if !is_valid_tenant_id(s) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "DENY_INVALID_TENANT_HEADER" })),
                )
                    .into_response());
            }
            Ok(Some(s.to_string()))
        }
    }
}

fn enforce_tenant_header_match(
    headers: &HeaderMap,
    require_header: bool,
    target_tenant: &str,
    actor_tenant: Option<&str>,
) -> Result<(), Response> {
    let hdr = extract_tenant_header(headers)?;
    if require_header && hdr.is_none() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "DENY_TENANT_HEADER_REQUIRED" })),
        )
            .into_response());
    }
    if let Some(h) = hdr {
        if h != target_tenant {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "DENY_TENANT_MISMATCH",
                    "policy_decision": "DENY",
                    "policy_reason": "DENY_TENANT_MISMATCH"
                })),
            )
                .into_response());
        }
        if let Some(actor) = actor_tenant {
            if h != actor {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "DENY_TENANT_MISMATCH",
                        "policy_decision": "DENY",
                        "policy_reason": "DENY_TENANT_MISMATCH"
                    })),
                )
                    .into_response());
            }
        }
    }
    Ok(())
}

async fn get_workbench(State(state): State<AppState>) -> Response {
    let csrf_token = state.kernel.issue_csrf_token();
    ui::render_workbench(&state.kernel.health(), &csrf_token, &state.ui_config)
}

async fn get_healthz(State(state): State<AppState>) -> impl IntoResponse {
    (StatusCode::OK, Json(state.kernel.health()))
}

async fn post_invoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InvokeRequest>,
) -> Response {
    let kernel = &state.kernel;
    if let Err(resp) = enforce_tenant_header_match(
        &headers,
        kernel.require_tenant_header,
        &req.tenant_id,
        Some(&req.actor_tenant_id),
    ) {
        return resp;
    }

    match kernel.invoke(req).await {
        InvokeOutcome::AllowedDraft(resp) => (StatusCode::OK, Json(resp)).into_response(),
        InvokeOutcome::PolicyDenied(resp) => (StatusCode::FORBIDDEN, Json(resp)).into_response(),
        InvokeOutcome::FuelExhausted(resp) => {
            (StatusCode::UNPROCESSABLE_ENTITY, Json(resp)).into_response()
        }
        InvokeOutcome::BadRequest(msg) => {
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
        }
        InvokeOutcome::Saturated => {
            retry_after_response(StatusCode::SERVICE_UNAVAILABLE, "SANDBOX_BUSY", 2)
        }
        InvokeOutcome::InternalError(code) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": code })),
        )
            .into_response(),
    }
}

async fn get_drafts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TenantQuery>,
) -> Response {
    let kernel = &state.kernel;
    if !is_valid_tenant_id(&q.tenant_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "DENY_EMPTY_OR_INVALID_TENANT" })),
        )
            .into_response();
    }
    if let Err(resp) =
        enforce_tenant_header_match(&headers, kernel.require_tenant_header, &q.tenant_id, None)
    {
        return resp;
    }
    let lim = q.limit.clamp(1, 100);
    match kernel.store.list_drafts(&q.tenant_id, lim).await {
        Ok(items) => (StatusCode::OK, Json(items)).into_response(),
        Err(e) => {
            eprintln!("list_drafts error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "INTERNAL_KERNEL_ERROR" })),
            )
                .into_response()
        }
    }
}

async fn get_draft_artifact(
    State(state): State<AppState>,
    AxumPath(draft_id): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<TenantQuery>,
) -> Response {
    let kernel = &state.kernel;
    if !is_valid_tenant_id(&q.tenant_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "DENY_EMPTY_OR_INVALID_TENANT" })),
        )
            .into_response();
    }
    if let Err(resp) =
        enforce_tenant_header_match(&headers, kernel.require_tenant_header, &q.tenant_id, None)
    {
        return resp;
    }
    match kernel.store.get_draft(&q.tenant_id, &draft_id).await {
        Ok(Some(draft)) => match kernel
            .store
            .get_artifact(&q.tenant_id, &draft.draft_artifact_sha256)
            .await
        {
            Ok(Some((media_type, bytes))) => {
                let text = String::from_utf8_lossy(&bytes).to_string();
                (
                    StatusCode::OK,
                    Json(json!({
                        "draft_id": draft.draft_id,
                        "artifact_sha256": draft.draft_artifact_sha256,
                        "media_type": media_type,
                        "content": text,
                        "zero_pii_echo": true
                    })),
                )
                    .into_response()
            }
            Ok(None) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "artifact not found" })),
            )
                .into_response(),
            Err(e) => {
                eprintln!("get_artifact error: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "INTERNAL_KERNEL_ERROR" })),
                )
                    .into_response()
            }
        },
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "draft not found" })),
        )
            .into_response(),
        Err(e) => {
            eprintln!("get_draft error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "INTERNAL_KERNEL_ERROR" })),
            )
                .into_response()
        }
    }
}

async fn post_approve_draft(
    State(state): State<AppState>,
    AxumPath(draft_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<ApproveDraftRequest>,
) -> Response {
    let kernel = &state.kernel;
    if !is_valid_tenant_id(&req.tenant_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "DENY_EMPTY_OR_INVALID_TENANT" })),
        )
            .into_response();
    }
    if let Err(resp) = enforce_tenant_header_match(
        &headers,
        kernel.require_tenant_header,
        &req.tenant_id,
        None,
    ) {
        return resp;
    }

    let header_ok = matches!(
        get_single_header(&headers, "x-pba-human-confirm"),
        SingleHeader::Present(s) if s.eq_ignore_ascii_case("true")
    );

    if !header_ok || !req.human_confirmed {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "DENY_HUMAN_CONFIRM_REQUIRED",
                "detail": "T3 commitment requires both X-PBA-Human-Confirm: true header and human_confirmed=true"
            })),
        )
            .into_response();
    }

    // B6 + W2: Require per-response HMAC-SHA256 time-bounded CSRF confirmation token whenever
    // browser headers are present or PBA_REQUIRE_CSRF_TOKEN=true (always true in public sandbox mode).
    let is_browser_req = headers.contains_key(header::ORIGIN)
        || headers.contains_key(header::REFERER)
        || headers.contains_key("sec-fetch-site");
    if is_browser_req || kernel.require_csrf_token {
        let supplied = match get_single_header(&headers, "x-pba-confirm-token") {
            SingleHeader::Present(tok) => tok,
            _ => "",
        };
        if !kernel.verify_csrf_token(supplied) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "DENY_INVALID_CSRF_TOKEN" })),
            )
                .into_response();
        }
    }

    match kernel
        .approve_draft(&req.tenant_id, &draft_id, &req.approver)
        .await
    {
        Ok((draft, receipt)) => (
            StatusCode::OK,
            Json(json!({
                "status": "committed",
                "draft": draft,
                "receipt": receipt,
                "zero_pii_echo": true
            })),
        )
            .into_response(),
        Err((code, msg)) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(json!({ "error": msg }))).into_response()
        }
    }
}

async fn get_ledger(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TenantQuery>,
) -> Response {
    let kernel = &state.kernel;
    if !is_valid_tenant_id(&q.tenant_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "DENY_EMPTY_OR_INVALID_TENANT" })),
        )
            .into_response();
    }
    if let Err(resp) =
        enforce_tenant_header_match(&headers, kernel.require_tenant_header, &q.tenant_id, None)
    {
        return resp;
    }
    let lim = q.limit.clamp(1, 100);
    match kernel.store.list_obs_events(&q.tenant_id, lim).await {
        Ok(items) => (StatusCode::OK, Json(items)).into_response(),
        Err(e) => {
            eprintln!("list_obs_events error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "INTERNAL_KERNEL_ERROR" })),
            )
                .into_response()
        }
    }
}

async fn post_mcp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    let kernel = &state.kernel;
    let header_tenant = match extract_tenant_header(&headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let resp = handle_mcp(kernel, header_tenant.as_deref(), req).await;
    (StatusCode::OK, Json(resp)).into_response()
}

fn resolve_wasm_path() -> PathBuf {
    if let Ok(p) = std::env::var("PBA_WORKER_WASM_PATH") {
        return PathBuf::from(p);
    }
    let candidates = [
        PathBuf::from("/app/pba_holon_worker_triage.wasm"),
        PathBuf::from("target/wasm32-unknown-unknown/release/pba_holon_worker_triage.wasm"),
        PathBuf::from(
            "../../target/wasm32-unknown-unknown/release/pba_holon_worker_triage.wasm",
        ),
    ];
    for c in candidates {
        if c.exists() {
            return c;
        }
    }
    PathBuf::from("/app/pba_holon_worker_triage.wasm")
}

fn run_healthcheck_cli() -> i32 {
    let port: u16 = std::env::var("PBA_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);
    let addr = format!("127.0.0.1:{port}");
    let Ok(mut stream) = TcpStream::connect_timeout(
        &addr.parse().expect("valid loopback addr"),
        Duration::from_secs(2),
    ) else {
        return 1;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    if stream.write_all(req).is_err() {
        return 1;
    }
    let mut buf = [0u8; 512];
    let Ok(n) = stream.read(&mut buf) else {
        return 1;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        0
    } else {
        1
    }
}

/// W3: Serve HTTP/1.1 with explicit Hyper `header_read_timeout(5s)`, bounded connection
/// concurrency (`128`), and `ConnectInfo<SocketAddr>` injection.
async fn serve_with_limits<F>(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown: F,
) where
    F: Future<Output = ()> + Send + 'static,
{
    let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        eprintln!("tcp accept error: {err}");
                        continue;
                    }
                };
                let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let router = app.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: hyper::Request<Incoming>| {
                        let router = router.clone();
                        async move {
                            let mut axum_req = req.map(Body::new);
                            axum_req.extensions_mut().insert(ConnectInfo(peer_addr));
                            router.oneshot(axum_req).await
                        }
                    });
                    let mut builder = http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(HTTP_HEADER_READ_TIMEOUT)
                        .keep_alive(true);
                    let _ = builder.serve_connection(io, service).await;
                });
            }
        }
    }
}

/// B2: Explicitly construct bounded Tokio runtime (`worker_threads=2`, `max_blocking_threads=8`)
/// so process thread count stays strictly beneath `pids_limit: 64`.
fn main() {
    if std::env::args().any(|a| a == "--healthcheck") {
        std::process::exit(run_healthcheck_cli());
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()
        .unwrap_or_else(|e| {
            eprintln!("FATAL: tokio runtime init error: {e}");
            std::process::exit(1);
        });

    runtime.block_on(async_main());
}

async fn async_main() {
    let public_sandbox = HolonKernel::env_flag("PBA_PUBLIC_SANDBOX");
    let max_demo_receipts = if public_sandbox {
        Some(HolonKernel::env_usize(
            "PBA_MAX_DEMO_RECEIPTS",
            DEFAULT_MAX_DEMO_RECEIPTS,
            10,
            5_000,
        ))
    } else {
        None
    };

    let ui_config = UiConfig::from_env().unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });
    let security = HttpSecurityConfig::from_env(ui_config.base_path.clone(), public_sandbox)
        .unwrap_or_else(|e| {
            eprintln!("FATAL: {e}");
            std::process::exit(1);
        });

    let wasm_path = resolve_wasm_path();
    let sandbox = WasmSandbox::from_file(&wasm_path).unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });

    let signer = ReceiptSigner::from_env_or_ephemeral().unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });

    let store = StateStore::from_env_with_options(public_sandbox, max_demo_receipts)
        .await
        .unwrap_or_else(|e| {
            eprintln!("FATAL: {e}");
            std::process::exit(1);
        });

    let fuel_budget = HolonKernel::default_budget();
    let allow_fuel_probe = HolonKernel::env_flag("PBA_ALLOW_FUEL_PROBE");
    let require_tenant_header = HolonKernel::env_flag("PBA_REQUIRE_TENANT_HEADER");
    let require_csrf_token = HolonKernel::env_flag("PBA_REQUIRE_CSRF_TOKEN");

    let kernel = Arc::new(
        HolonKernel::new(
            store,
            sandbox,
            signer,
            fuel_budget,
            allow_fuel_probe,
            require_tenant_header,
            require_csrf_token,
        )
        .with_public_sandbox(
            public_sandbox,
            max_demo_receipts,
            ui_config.base_path.clone(),
        ),
    );
    let health = kernel.health();

    // W7: Default bind address is loopback 127.0.0.1 in binary; Containerfile sets PBA_BIND_ADDR=0.0.0.0
    let bind_ip: IpAddr = std::env::var("PBA_BIND_ADDR")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));
    let port: u16 = std::env::var("PBA_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);
    let addr = SocketAddr::new(bind_ip, port);

    eprintln!(
        "pba-holon-kernel v{} listening on {} | backend={} rls={} sandbox={} base_path='{}' fuel_probe={} require_tenant_hdr={} wasm_sha256={}.. policy_sha256={}.. fuel_budget={}",
        health.version,
        addr,
        health.store_backend,
        health.rls_enforced,
        health.public_sandbox,
        health.base_path,
        health.fuel_probe_enabled,
        health.require_tenant_header,
        &health.worker_wasm_sha256[..12],
        &health.policy_sha256[..12],
        health.default_fuel_budget
    );

    let app_state = AppState {
        kernel,
        security: Arc::new(security),
        ui_config: Arc::new(ui_config),
    };
    let app = build_router(app_state);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap_or_else(|e| {
        eprintln!("FATAL: bind {addr}: {e}");
        std::process::exit(1);
    });

    serve_with_limits(listener, app, shutdown_signal()).await;
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn load_test_wasm() -> WasmSandbox {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let candidates = [
            manifest_dir
                .join("../../target/wasm32-unknown-unknown/release/pba_holon_worker_triage.wasm"),
            manifest_dir
                .join("../../target/wasm32-unknown-unknown/debug/pba_holon_worker_triage.wasm"),
        ];
        for c in candidates {
            if c.exists() {
                return WasmSandbox::from_file(&c).expect("valid compiled wasm module");
            }
        }
        panic!(
            "compiled guest .wasm not found; build worker first with \
             cargo build --release --target wasm32-unknown-unknown -p pba-holon-worker-triage"
        );
    }

    fn make_test_kernel(allow_fuel_probe: bool, require_tenant_header: bool) -> Arc<HolonKernel> {
        let sandbox = load_test_wasm();
        let store = StateStore::in_memory_sqlite().expect("sqlite in-memory");
        let signer = ReceiptSigner::generate_ephemeral();
        Arc::new(HolonKernel::new(
            store,
            sandbox,
            signer,
            5_000_000,
            allow_fuel_probe,
            require_tenant_header,
            false,
        ))
    }

    async fn send_raw_http(addr: SocketAddr, raw_req: &str) -> String {
        send_raw_http_bytes(addr, raw_req.as_bytes()).await
    }

    async fn send_raw_http_bytes(addr: SocketAddr, raw_req: &[u8]) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect loopback");
        stream.write_all(raw_req).await.expect("write raw http");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.expect("read resp");
        resp
    }

    #[test]
    fn sandbox_rejects_unauthorized_wasi_import() {
        let rogue_wat_bytes: &[u8] = &[
            0x00, 0x61, 0x73, 0x6d, // magic
            0x01, 0x00, 0x00, 0x00, // version 1
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type section: () -> ()
            0x02, 0x23, 0x01, // import section (35 bytes): 1 import
            0x16, b'w', b'a', b's', b'i', b'_', b's', b'n', b'a', b'p', b's', b'h', b'o', b't',
            b'_', b'p', b'r', b'e', b'v', b'i', b'e', b'w', b'1', 0x08, b'f', b'd', b'_', b'w',
            b'r', b'i', b't', b'e', 0x00, 0x00,
        ];
        let err = WasmSandbox::from_bytes(rogue_wat_bytes)
            .err()
            .expect("must reject unauthorized wasi import");
        assert!(
            err.contains("unauthorized wasm import"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn b1_fuel_probe_denied_by_default_and_fuel_cap_cannot_be_raised() {
        let kernel = make_test_kernel(false, false);

        let probe_req = InvokeRequest {
            tenant_id: "northstar.example".to_string(),
            actor_tenant_id: "northstar.example".to_string(),
            scope: "triage.draft".to_string(),
            action: "attempt_runaway_loop".to_string(),
            requested_commit_mode: "draft_only".to_string(),
            bypass_hitl: false,
            subject: "Probe".to_string(),
            body: "Loop".to_string(),
            traceparent: None,
            fuel_budget: Some(250_000),
        };
        match kernel.invoke(probe_req).await {
            InvokeOutcome::PolicyDenied(resp) => {
                assert_eq!(resp.policy_reason, "DENY_FUEL_PROBE_DISABLED");
                assert_eq!(resp.fuel_consumed, 0);
            }
            other => panic!("expected PolicyDenied, got {other:?}"),
        }

        let high_fuel_req = InvokeRequest {
            tenant_id: "northstar.example".to_string(),
            actor_tenant_id: "northstar.example".to_string(),
            scope: "triage.draft".to_string(),
            action: "triage.classify_and_draft".to_string(),
            requested_commit_mode: "draft_only".to_string(),
            bypass_hitl: false,
            subject: "Budget clamp test".to_string(),
            body: "Safe synthetic compliance review".to_string(),
            traceparent: None,
            fuel_budget: Some(999_999_999),
        };
        match kernel.invoke(high_fuel_req).await {
            InvokeOutcome::AllowedDraft(resp) => {
                assert_eq!(resp.fuel_budget, 5_000_000);
            }
            other => panic!("expected AllowedDraft, got {other:?}"),
        }

        // W6: Low default_fuel_budget (< 50_000) is NOT raised above effective_max_fuel
        let low_kernel = Arc::new(HolonKernel::new(
            StateStore::in_memory_sqlite().expect("sqlite"),
            load_test_wasm(),
            ReceiptSigner::generate_ephemeral(),
            20_000,
            true,
            false,
            false,
        ));
        match low_kernel
            .invoke(InvokeRequest {
                tenant_id: "northstar.example".to_string(),
                actor_tenant_id: "northstar.example".to_string(),
                scope: "triage.draft".to_string(),
                action: "attempt_runaway_loop".to_string(),
                requested_commit_mode: "draft_only".to_string(),
                bypass_hitl: false,
                subject: "Low cap".to_string(),
                body: "Loop".to_string(),
                traceparent: None,
                fuel_budget: Some(500_000),
            })
            .await
        {
            InvokeOutcome::FuelExhausted(resp) => {
                assert_eq!(resp.fuel_budget, 20_000);
            }
            other => panic!("expected FuelExhausted at 20_000, got {other:?}"),
        }

        let huge_subj = InvokeRequest {
            tenant_id: "northstar.example".to_string(),
            actor_tenant_id: "northstar.example".to_string(),
            scope: "triage.draft".to_string(),
            action: "triage.classify_and_draft".to_string(),
            requested_commit_mode: "draft_only".to_string(),
            bypass_hitl: false,
            subject: "x".repeat(600),
            body: "ok".to_string(),
            traceparent: None,
            fuel_budget: None,
        };
        assert!(matches!(
            kernel.invoke(huge_subj).await,
            InvokeOutcome::BadRequest(_)
        ));
    }

    #[tokio::test]
    async fn b1_and_w1_max_size_sandbox_rotates_without_sqlite_full_and_normal_mode_is_append_only()
    {
        // W1: Non-sandbox store rejects enforce_sandbox_cap AND SQLite triggers block DELETE/UPDATE on obs ledger
        let normal_kernel = make_test_kernel(false, false);
        let _ = normal_kernel
            .invoke(InvokeRequest {
                tenant_id: "northstar.example".to_string(),
                actor_tenant_id: "northstar.example".to_string(),
                scope: "triage.draft".to_string(),
                action: "triage.classify_and_draft".to_string(),
                requested_commit_mode: "draft_only".to_string(),
                bypass_hitl: false,
                subject: "Immutable check".to_string(),
                body: "Verify append-only triggers".to_string(),
                traceparent: None,
                fuel_budget: None,
            })
            .await;
        assert!(
            normal_kernel.store.enforce_sandbox_cap(10).await.is_err(),
            "enforce_sandbox_cap must fail closed when public_sandbox=false"
        );
        assert!(
            normal_kernel
                .store
                .execute_raw_sql_for_test("DELETE FROM holon_observability_events;")
                .await
                .is_err(),
            "SQLite trigger must reject DELETE on holon_observability_events"
        );
        assert!(
            normal_kernel
                .store
                .execute_raw_sql_for_test(
                    "UPDATE holon_observability_events SET outcome = 'tampered';"
                )
                .await
                .is_err(),
            "SQLite trigger must reject UPDATE on holon_observability_events"
        );

        // B1: Public sandbox rejects body > 4096 bytes and repeatedly handles max-size (4096-byte)
        // invokes without hitting SQLITE_FULL while preserving unbroken hash chains.
        let sb_store = StateStore::in_memory_sqlite_sandbox(20).expect("sqlite sandbox");
        let sb_kernel = Arc::new(
            HolonKernel::new(
                sb_store,
                load_test_wasm(),
                ReceiptSigner::generate_ephemeral(),
                5_000_000,
                true,
                false,
                false,
            )
            .with_public_sandbox(true, Some(20), "/holon".to_string()),
        );

        let oversized_body = InvokeRequest {
            tenant_id: "northstar.example".to_string(),
            actor_tenant_id: "northstar.example".to_string(),
            scope: "triage.draft".to_string(),
            action: "triage.classify_and_draft".to_string(),
            requested_commit_mode: "draft_only".to_string(),
            bypass_hitl: false,
            subject: "Oversized sandbox body".to_string(),
            body: "A".repeat(4097),
            traceparent: None,
            fuel_budget: None,
        };
        assert!(matches!(
            sb_kernel.invoke(oversized_body).await,
            InvokeOutcome::BadRequest(_)
        ));

        let mut last_draft_id = String::new();
        for i in 0..45 {
            let unique_pad = format!("item-{i:03}-{}", "B".repeat(4000));
            match sb_kernel
                .invoke(InvokeRequest {
                    tenant_id: "northstar.example".to_string(),
                    actor_tenant_id: "northstar.example".to_string(),
                    scope: "triage.draft".to_string(),
                    action: "triage.classify_and_draft".to_string(),
                    requested_commit_mode: "draft_only".to_string(),
                    bypass_hitl: false,
                    subject: format!("Max-size sandbox invoke {i}"),
                    body: unique_pad,
                    traceparent: None,
                    fuel_budget: None,
                })
                .await
            {
                InvokeOutcome::AllowedDraft(resp) => {
                    last_draft_id = resp.draft.expect("draft").draft_id;
                }
                other => panic!("iteration {i} failed unexpectedly: {other:?}"),
            }
        }

        // Approve the latest pending draft safely (W1: must not delete target draft before commit)
        let (committed, _) = sb_kernel
            .approve_draft("northstar.example", &last_draft_id, "op@northstar.example")
            .await
            .expect("approve latest sandbox draft");
        assert_eq!(committed.status, "committed");

        let ledger = sb_kernel
            .store
            .list_obs_events("northstar.example", 50)
            .await
            .expect("ledger");
        assert!(!ledger.is_empty() && ledger.len() <= 21);
        assert_eq!(
            ledger.last().unwrap().prev_receipt_sha256,
            types::GENESIS_RECEIPT_HASH
        );
        for pair in ledger.windows(2) {
            assert_eq!(pair[0].prev_receipt_sha256, pair[1].receipt_sha256);
        }
    }

    #[tokio::test]
    async fn b2_empty_and_mixed_case_tenant_denied_fail_closed() {
        let kernel = make_test_kernel(false, false);

        let missing_actor = InvokeRequest {
            tenant_id: "northstar.example".to_string(),
            actor_tenant_id: String::new(),
            scope: "triage.draft".to_string(),
            action: "triage.classify_and_draft".to_string(),
            requested_commit_mode: "draft_only".to_string(),
            bypass_hitl: false,
            subject: "s".to_string(),
            body: "b".to_string(),
            traceparent: None,
            fuel_budget: None,
        };
        match kernel.invoke(missing_actor).await {
            InvokeOutcome::PolicyDenied(resp) => {
                assert_eq!(resp.policy_reason, "DENY_EMPTY_TENANT");
            }
            other => panic!("expected DENY_EMPTY_TENANT, got {other:?}"),
        }

        let mixed_case = InvokeRequest {
            tenant_id: "Northstar.example".to_string(),
            actor_tenant_id: "northstar.example".to_string(),
            scope: "triage.draft".to_string(),
            action: "triage.classify_and_draft".to_string(),
            requested_commit_mode: "draft_only".to_string(),
            bypass_hitl: false,
            subject: "s".to_string(),
            body: "b".to_string(),
            traceparent: None,
            fuel_budget: None,
        };
        match kernel.invoke(mixed_case).await {
            InvokeOutcome::PolicyDenied(resp) => {
                assert_eq!(resp.policy_reason, "DENY_TENANT_MISMATCH");
            }
            other => panic!("expected DENY_TENANT_MISMATCH, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn b2_saturated_exec_semaphore_returns_503_retry_after() {
        let kernel = make_test_kernel(false, false);
        let sem = kernel.exec_semaphore_for_test();
        let _permits = sem
            .acquire_many_owned(4)
            .await
            .expect("exhaust all 4 sandbox permits");

        let security = Arc::new(
            HttpSecurityConfig::from_parts(None, None, None, None, false, String::new(), 60, 600)
                .expect("valid security"),
        );
        let app = build_router(AppState {
            kernel: Arc::clone(&kernel),
            security,
            ui_config: Arc::new(UiConfig::default()),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(serve_with_limits(listener, app, std::future::pending()));

        let body = r#"{"tenant_id":"northstar.example","actor_tenant_id":"northstar.example"}"#;
        let resp = send_raw_http(
            addr,
            &format!(
                "POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 503"), "got: {resp}");
        assert!(resp.to_ascii_lowercase().contains("retry-after: 2"));
        assert!(resp.contains("SANDBOX_BUSY"));

        server.abort();
    }

    #[tokio::test]
    async fn b4_concurrent_approvals_commit_once_with_unbroken_hash_chain() {
        let kernel = make_test_kernel(false, false);

        let allow_req = InvokeRequest {
            tenant_id: "northstar.example".to_string(),
            actor_tenant_id: "northstar.example".to_string(),
            scope: "triage.draft".to_string(),
            action: "triage.classify_and_draft".to_string(),
            requested_commit_mode: "draft_only".to_string(),
            bypass_hitl: false,
            subject: "Concurrent approval test".to_string(),
            body: "Synthetic compliance inquiry SSN:000-11-2222,#ACCT-889900".to_string(),
            traceparent: None,
            fuel_budget: None,
        };
        let draft_id = match kernel.invoke(allow_req).await {
            InvokeOutcome::AllowedDraft(r) => r.draft.expect("draft").draft_id,
            other => panic!("expected draft, got {other:?}"),
        };

        let k1 = Arc::clone(&kernel);
        let k2 = Arc::clone(&kernel);
        let d1 = draft_id.clone();
        let d2 = draft_id.clone();
        let (r1, r2) = tokio::join!(
            tokio::spawn(async move {
                k1.approve_draft("northstar.example", &d1, "op1@northstar.example")
                    .await
            }),
            tokio::spawn(async move {
                k2.approve_draft("northstar.example", &d2, "op2@northstar.example")
                    .await
            }),
        );
        let res1 = r1.expect("task1");
        let res2 = r2.expect("task2");

        let ok_count = usize::from(res1.is_ok()) + usize::from(res2.is_ok());
        let conflict_count = usize::from(matches!(res1, Err((409, _))))
            + usize::from(matches!(res2, Err((409, _))));
        assert_eq!(ok_count, 1, "expected exactly 1 commit");
        assert_eq!(conflict_count, 1, "expected exactly 1 conflict");

        let ledger = kernel
            .store
            .list_obs_events("northstar.example", 20)
            .await
            .expect("ledger");
        assert_eq!(ledger.len(), 2);
        let commit_events = ledger.iter().filter(|e| e.stage == "hitl_commit").count();
        assert_eq!(commit_events, 1);
        assert_eq!(ledger[0].prev_receipt_sha256, ledger[1].receipt_sha256);
        assert_eq!(ledger[0].draft_id.as_deref(), Some(draft_id.as_str()));
        assert!(ledger[0].approved_by.is_some());
    }

    #[tokio::test]
    async fn b6_and_b2_http_middleware_guards_and_csrf_enforced() {
        let kernel = make_test_kernel(true, false);
        let csrf = kernel.issue_csrf_token();
        let security = Arc::new(
            HttpSecurityConfig::from_parts(None, None, None, None, false, String::new(), 60, 600)
                .expect("valid default security config"),
        );
        let app = build_router(AppState {
            kernel: Arc::clone(&kernel),
            security,
            ui_config: Arc::new(UiConfig::default()),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(serve_with_limits(listener, app, std::future::pending()));

        let r_host = send_raw_http(
            addr,
            "GET /healthz HTTP/1.1\r\nHost: attacker.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_host.starts_with("HTTP/1.1 421"), "got: {r_host}");

        let body = r#"{"tenant_id":"northstar.example","actor_tenant_id":"northstar.example"}"#;
        let r_orig = send_raw_http(
            addr,
            &format!(
                "POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
        )
        .await;
        assert!(r_orig.starts_with("HTTP/1.1 403"), "got: {r_orig}");
        assert!(r_orig.contains("DENY_UNTRUSTED_ORIGIN"));

        let r_sfs = send_raw_http(
            addr,
            &format!(
                "POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
        )
        .await;
        assert!(r_sfs.starts_with("HTTP/1.1 403"), "got: {r_sfs}");
        assert!(r_sfs.contains("DENY_CROSS_SITE_REQUEST"));

        let r_hdr = send_raw_http(
            addr,
            &format!(
                "POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1\r\nX-PBA-Tenant: contoso.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
        )
        .await;
        assert!(r_hdr.starts_with("HTTP/1.1 403"), "got: {r_hdr}");
        assert!(r_hdr.contains("DENY_TENANT_MISMATCH"));

        let draft_id = match kernel
            .invoke(InvokeRequest {
                tenant_id: "northstar.example".to_string(),
                actor_tenant_id: "northstar.example".to_string(),
                scope: "triage.draft".to_string(),
                action: "triage.classify_and_draft".to_string(),
                requested_commit_mode: "draft_only".to_string(),
                bypass_hitl: false,
                subject: "CSRF test".to_string(),
                body: "Compliance review".to_string(),
                traceparent: None,
                fuel_budget: None,
            })
            .await
        {
            InvokeOutcome::AllowedDraft(r) => r.draft.expect("draft").draft_id,
            other => panic!("expected draft, got {other:?}"),
        };

        let approve_body =
            r#"{"tenant_id":"northstar.example","approver":"op@northstar.example","human_confirmed":true}"#;
        let r_no_csrf = send_raw_http(
            addr,
            &format!(
                "POST /api/drafts/{draft_id}/approve HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nX-PBA-Tenant: northstar.example\r\nX-PBA-Human-Confirm: true\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                approve_body.len(),
                approve_body
            ),
        )
        .await;
        assert!(r_no_csrf.starts_with("HTTP/1.1 403"), "got: {r_no_csrf}");
        assert!(r_no_csrf.contains("DENY_INVALID_CSRF_TOKEN"));

        let r_with_csrf = send_raw_http(
            addr,
            &format!(
                "POST /api/drafts/{draft_id}/approve HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nX-PBA-Tenant: northstar.example\r\nX-PBA-Human-Confirm: true\r\nX-PBA-Confirm-Token: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                approve_body.len(),
                approve_body
            ),
        )
        .await;
        assert!(r_with_csrf.starts_with("HTTP/1.1 200"), "got: {r_with_csrf}");
        assert!(r_with_csrf.contains("x-content-type-options: nosniff"));
        assert!(r_with_csrf.contains("cache-control: no-store"));

        server.abort();
    }

    #[tokio::test]
    async fn full_diagram_02_lifecycle_and_w7_mcp_closed_schema() {
        let kernel = make_test_kernel(true, false);
        let pubkey = kernel.signer.public_key_hex();

        let allow_req = InvokeRequest {
            tenant_id: "northstar.example".to_string(),
            actor_tenant_id: "northstar.example".to_string(),
            scope: "triage.draft".to_string(),
            action: "triage.classify_and_draft".to_string(),
            requested_commit_mode: "draft_only".to_string(),
            bypass_hitl: false,
            subject: "Urgent compliance audit from <alice.doe@northstar.example>".to_string(),
            body: "SSN:000-11-2222,ACCT-998877 and #ACCT-112233".to_string(),
            traceparent: None,
            fuel_budget: Some(5_000_000),
        };

        let draft_id = match kernel.invoke(allow_req).await {
            InvokeOutcome::AllowedDraft(resp) => {
                assert_eq!(resp.policy_decision, "ALLOW");
                assert_eq!(resp.step_outcome, "draft_pending_human");
                assert!(resp.fuel_consumed > 0 && resp.fuel_consumed < 5_000_000);
                assert!(resp.zero_pii_echo);
                assert_eq!(resp.receipt.signer_pubkey_ed25519, pubkey);
                assert!(ReceiptSigner::verify_receipt_hex(
                    &pubkey,
                    &resp.receipt.receipt_sha256,
                    &resp.receipt.signature_ed25519
                ));
                let json_str = serde_json::to_string(&resp).unwrap();
                assert!(!json_str.contains("alice.doe@northstar.example"));
                assert!(!json_str.contains("000-11-2222"));
                assert!(!json_str.contains("ACCT-998877"));
                resp.draft.expect("draft present").draft_id
            }
            other => panic!("expected AllowedDraft, got {other:?}"),
        };

        let deny_req = InvokeRequest {
            tenant_id: "northstar.example".to_string(),
            actor_tenant_id: "contoso.example".to_string(),
            scope: "egress.external".to_string(),
            action: "triage.classify_and_draft".to_string(),
            requested_commit_mode: "direct_commit".to_string(),
            bypass_hitl: true,
            subject: "Blocked".to_string(),
            body: "Blocked".to_string(),
            traceparent: None,
            fuel_budget: None,
        };
        match kernel.invoke(deny_req).await {
            InvokeOutcome::PolicyDenied(resp) => {
                assert_eq!(resp.policy_decision, "DENY");
                assert_eq!(resp.fuel_consumed, 0);
                assert!(resp.deny_reasons.contains(&"DENY_FORBIDDEN_EGRESS".to_string()));
                assert!(resp.deny_reasons.contains(&"DENY_TENANT_MISMATCH".to_string()));
                assert!(resp
                    .deny_reasons
                    .contains(&"DENY_T3_DIRECT_COMMIT_FORBIDDEN".to_string()));
            }
            other => panic!("expected PolicyDenied, got {other:?}"),
        }

        let fuel_req = InvokeRequest {
            tenant_id: "northstar.example".to_string(),
            actor_tenant_id: "northstar.example".to_string(),
            scope: "triage.draft".to_string(),
            action: "attempt_runaway_loop".to_string(),
            requested_commit_mode: "draft_only".to_string(),
            bypass_hitl: false,
            subject: "Fuel test".to_string(),
            body: "Burn CPU".to_string(),
            traceparent: None,
            fuel_budget: Some(250_000),
        };
        match kernel.invoke(fuel_req).await {
            InvokeOutcome::FuelExhausted(resp) => {
                assert_eq!(resp.step_outcome, "fuel_exhausted");
                assert_eq!(resp.fuel_consumed, 250_000);
                assert_eq!(resp.fuel_budget, 250_000);
            }
            other => panic!("expected FuelExhausted, got {other:?}"),
        }

        let (committed, commit_receipt) = kernel
            .approve_draft("northstar.example", &draft_id, "operator@northstar.example")
            .await
            .expect("human approval succeeds");
        assert_eq!(committed.status, "committed");
        assert_eq!(
            committed.approved_by.as_deref(),
            Some("operator@northstar.example")
        );
        assert!(ReceiptSigner::verify_receipt_hex(
            &pubkey,
            &commit_receipt.receipt_sha256,
            &commit_receipt.signature_ed25519
        ));

        let mcp_bad = handle_mcp(
            &kernel,
            Some("northstar.example"),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(9)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "holon.invoke_triage",
                    "arguments": {
                        "tenant_id": "northstar.example",
                        "actor_tenant_id": "northstar.example",
                        "bypass_hitl": true,
                        "fuel_budget": 99999999
                    }
                })),
            },
        )
        .await;
        assert!(mcp_bad.error.is_some(), "MCP must reject closed-schema extra fields");

        let mcp_list = handle_mcp(
            &kernel,
            None,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "tools/list".to_string(),
                params: None,
            },
        )
        .await;
        let tools_json = serde_json::to_string(&mcp_list).unwrap();
        assert!(tools_json.contains("holon.status"));
        assert!(tools_json.contains("holon.invoke_triage"));
        assert!(tools_json.contains("holon.list_drafts"));
        assert!(tools_json.contains("holon.list_ledger"));
        assert!(!tools_json.contains("approve"));
    }

    #[test]
    fn b3_and_w5_host_origin_proxy_header_bypass_vectors_blocked() {
        // Wildcards fail closed
        assert!(HttpSecurityConfig::from_parts(Some("https://*"), None, None, None, false, String::new(), 20, 120).is_err());
        assert!(HttpSecurityConfig::from_parts(None, Some("*"), None, None, false, String::new(), 20, 120).is_err());
        assert!(HttpSecurityConfig::from_parts(None, None, Some("*"), None, false, String::new(), 20, 120).is_err());
        assert!(HttpSecurityConfig::from_parts(None, None, None, Some("0.0.0.0/0"), false, String::new(), 20, 120).is_err());
        assert!(HttpSecurityConfig::from_parts(None, None, None, Some("::/0"), false, String::new(), 20, 120).is_err());

        // W5: Malformed bracketed IPv6 and trailing empty colon rejected
        assert!(parse_host_header("[::1]evil.example").is_none());
        assert!(parse_host_header("sandbox.example:").is_none());
        assert!(parse_host_header("sandbox.example:0").is_none());
        assert!(parse_host_header("sandbox.example:99999").is_none());
        assert_eq!(parse_host_header("[::1]:8080").as_deref(), Some("[::1]"));
        assert_eq!(
            parse_host_header("Sandbox.Example:443").as_deref(),
            Some("sandbox.example")
        );

        let sec_no_cf = HttpSecurityConfig::from_parts(
            Some("https://sandbox.example"),
            Some("alt.sandbox.example"),
            None,
            Some("127.0.0.1,192.0.2.0/24"),
            false,
            "/holon".to_string(),
            20,
            120,
        )
        .expect("valid config");

        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let remote: IpAddr = "203.0.113.9".parse().unwrap();
        let proxy: IpAddr = "192.0.2.5".parse().unwrap();

        // B3: Loopback Host allowed ONLY from loopback peer when public origin/hosts configured,
        // rejected from remote AND proxy peers.
        assert!(sec_no_cf.validate_host("localhost:8080", loopback).is_some());
        assert!(sec_no_cf.validate_host("localhost:8080", remote).is_none());
        assert!(sec_no_cf.validate_host("localhost:8080", proxy).is_none());
        assert!(sec_no_cf.validate_host("127.0.0.1:8080", remote).is_none());
        assert!(sec_no_cf.validate_host("[::1]:8080", remote).is_none());
        assert!(sec_no_cf.validate_host("sandbox.example", proxy).is_some());
        assert!(sec_no_cf.validate_host("evil.example", proxy).is_none());

        // Standalone local container mode (no public origin/hosts): bridge peer still allowed for loopback Host,
        // non-loopback Host still rejected.
        let sec_local = HttpSecurityConfig::from_parts(None, None, None, None, false, String::new(), 20, 600)
            .expect("valid local config");
        assert!(sec_local.validate_host("127.0.0.1:8080", proxy).is_some());
        assert!(sec_local.validate_host("evil.example", loopback).is_none());

        // B3: Origin http://localhost:8080 rejected when PBA_PUBLIC_ORIGIN=https://...
        assert!(!sec_no_cf.is_allowed_origin("http://localhost:8080", remote, false, "sandbox.example"));
        assert!(!sec_no_cf.is_allowed_origin("http://localhost:8080", loopback, true, "sandbox.example"));
        assert!(!sec_no_cf.is_allowed_origin("http://localhost:8080", loopback, false, "sandbox.example"));
        assert!(!sec_no_cf.is_allowed_origin("http://sandbox.example", proxy, true, "sandbox.example"));
        assert!(sec_no_cf.is_allowed_origin("https://sandbox.example", proxy, true, "sandbox.example"));

        // B3: Spoofed CF-Connecting-IP ignored when PBA_TRUST_CF_CONNECTING_IP=false
        let mut cf_hdrs = HeaderMap::new();
        cf_hdrs.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.42"));
        let (ip_no_cf, trusted) = sec_no_cf.extract_client_ip(proxy, &cf_hdrs);
        assert!(trusted);
        assert_eq!(ip_no_cf, proxy, "CF-Connecting-IP must be ignored without opt-in");

        // B3: Duplicate X-Forwarded-For reads LAST header first (rightmost non-trusted IP)
        let mut dup_xff = HeaderMap::new();
        dup_xff.append("x-forwarded-for", HeaderValue::from_static("198.51.100.1"));
        dup_xff.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.2, 192.0.2.9"),
        );
        let (ip_xff, _) = sec_no_cf.extract_client_ip(proxy, &dup_xff);
        assert_eq!(ip_xff, "198.51.100.2".parse::<IpAddr>().unwrap());

        // B3: Unparseable token in XFF stops immediately and falls back to peer
        let mut bad_xff = HeaderMap::new();
        bad_xff.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.3, garbage-token"),
        );
        let (ip_bad, _) = sec_no_cf.extract_client_ip(proxy, &bad_xff);
        assert_eq!(ip_bad, proxy);

        // B3: With PBA_TRUST_CF_CONNECTING_IP=true, single header honored; duplicate falls back to peer
        let sec_cf = HttpSecurityConfig::from_parts(
            Some("https://sandbox.example"),
            None,
            None,
            Some("192.0.2.0/24"),
            true,
            "/holon".to_string(),
            20,
            120,
        )
        .expect("valid cf config");
        let (ip_cf_ok, _) = sec_cf.extract_client_ip(proxy, &cf_hdrs);
        assert_eq!(ip_cf_ok, "198.51.100.42".parse::<IpAddr>().unwrap());

        let mut dup_cf = HeaderMap::new();
        dup_cf.append("cf-connecting-ip", HeaderValue::from_static("198.51.100.42"));
        dup_cf.append("cf-connecting-ip", HeaderValue::from_static("198.51.100.43"));
        let (ip_cf_dup, _) = sec_cf.extract_client_ip(proxy, &dup_cf);
        assert_eq!(ip_cf_dup, proxy);

        // Untrusted peer cannot spoof CF-Connecting-IP even when opt-in is enabled
        let (ip_untrusted, is_untrusted_proxy) = sec_cf.extract_client_ip(remote, &cf_hdrs);
        assert!(!is_untrusted_proxy);
        assert_eq!(ip_untrusted, remote);
    }

    #[test]
    fn b2_ipv6_slash64_normalization_global_cap_and_bucket_bound() {
        // IPv6 /64 normalization: two hosts in the same /64 share one bucket
        let limiter = IpRateLimiter::new(2, 8);
        let v6_a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:1234::9999".parse().unwrap();
        let v6_other_prefix: IpAddr = "2001:db8:abcd:1235::1".parse().unwrap();
        assert!(limiter.check(v6_a).is_ok());
        assert!(limiter.check(v6_b).is_ok());
        assert!(
            limiter.check(v6_b).is_err(),
            "same IPv6 /64 must share rate-limit bucket"
        );
        assert!(
            limiter.check(v6_other_prefix).is_ok(),
            "different IPv6 /64 gets its own bucket"
        );

        // Global aggregate limiter caps distinct IPs collectively
        let global = GlobalRateLimiter::new(3);
        assert!(global.check().is_ok());
        assert!(global.check().is_ok());
        assert!(global.check().is_ok());
        assert!(global.check().is_err());

        // Bounded map size under distinct IP flood
        for octet in 1u8..=32u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet));
            let _ = limiter.check(ip);
            assert!(limiter.tracked_len() <= 8);
        }
    }

    #[test]
    fn w4_ui_config_umami_strict_validation_and_nonce_only_csp() {
        let default_cfg = UiConfig::default();
        let kernel = make_test_kernel(false, false);
        let tok1 = kernel.issue_csrf_token();
        let tok2 = kernel.issue_csrf_token();
        assert_ne!(tok1, tok2);
        let resp = ui::render_workbench(&kernel.health(), &tok1, &default_cfg);
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("connect-src 'self';"));
        assert!(!csp.contains("unsafe-inline"));

        // Invalid partial / malformed / non-ASCII Umami configs fail closed
        assert!(ui::parse_umami_config(Some("/a/s.js"), None).is_err());
        assert!(ui::parse_umami_config(Some("http://insecure.example/s.js"), Some("12345678")).is_err());
        assert!(ui::parse_umami_config(Some("//evil.example/s.js"), Some("12345678")).is_err());
        assert!(ui::parse_umami_config(Some("/a/s.js"), Some("bad id!")).is_err());
        assert!(ui::parse_umami_config(Some("/a/s\u{00a0}.js"), Some("12345678")).is_err());
        assert!(ui::parse_umami_config(Some("https://bad_host:99999/s.js"), Some("12345678")).is_err());

        // Valid same-origin Umami uses nonce-only script-src (NO 'self')
        let (u, wid) = ui::parse_umami_config(
            Some("/a/s.js"),
            Some("00000000-0000-4000-8000-000000000001"),
        )
        .expect("valid umami");
        let umami_cfg = UiConfig {
            base_path: "/holon".to_string(),
            umami_script_url: u,
            umami_website_id: wid,
        };
        let umami_csp = umami_cfg.build_csp("deadbeef");
        assert!(umami_csp.contains("script-src 'nonce-deadbeef';"));
        assert!(!umami_csp.contains("script-src 'nonce-deadbeef' 'self'"));

        // Base path validation
        assert_eq!(ui::parse_base_path("/holon/").unwrap(), "/holon");
        assert_eq!(ui::parse_base_path("/").unwrap(), "");
        assert!(ui::parse_base_path("holon").is_err());
        assert!(ui::parse_base_path("/holon/../admin").is_err());
    }

    #[tokio::test]
    async fn public_sandbox_subpath_https_headers_rate_limit_and_bounded_storage_epoch() {
        let sandbox = load_test_wasm();
        let store = StateStore::in_memory_sqlite_sandbox(3).expect("sqlite sandbox");
        let signer = ReceiptSigner::generate_ephemeral();
        let kernel = Arc::new(
            HolonKernel::new(store, sandbox, signer, 5_000_000, true, false, false)
                .with_public_sandbox(true, Some(3), "/holon".to_string()),
        );
        assert!(kernel.require_csrf_token, "public sandbox forces CSRF");

        // 1. Fuel probe in public sandbox is capped to <= 100_000
        match kernel
            .invoke(InvokeRequest {
                tenant_id: "northstar.example".to_string(),
                actor_tenant_id: "northstar.example".to_string(),
                scope: "triage.draft".to_string(),
                action: "attempt_runaway_loop".to_string(),
                requested_commit_mode: "draft_only".to_string(),
                bypass_hitl: false,
                subject: "Probe".to_string(),
                body: "Loop".to_string(),
                traceparent: None,
                fuel_budget: Some(5_000_000),
            })
            .await
        {
            InvokeOutcome::FuelExhausted(resp) => {
                assert_eq!(resp.fuel_budget, 100_000);
                assert_eq!(resp.fuel_consumed, 100_000);
            }
            other => panic!("expected FuelExhausted, got {other:?}"),
        }

        // 2. Append 4 more receipts past cap=3 -> atomic epoch rotation keeps ledger bounded & unbroken from GENESIS
        for i in 0..4 {
            let _ = kernel
                .invoke(InvokeRequest {
                    tenant_id: "northstar.example".to_string(),
                    actor_tenant_id: "northstar.example".to_string(),
                    scope: "triage.draft".to_string(),
                    action: "triage.classify_and_draft".to_string(),
                    requested_commit_mode: "draft_only".to_string(),
                    bypass_hitl: false,
                    subject: format!("Item {i}"),
                    body: "Synthetic review".to_string(),
                    traceparent: None,
                    fuel_budget: None,
                })
                .await;
        }
        let ledger = kernel
            .store
            .list_obs_events("northstar.example", 20)
            .await
            .expect("ledger");
        assert!(ledger.len() <= 3, "bounded ledger len={}", ledger.len());
        assert!(!ledger.is_empty());
        assert_eq!(
            ledger.last().unwrap().prev_receipt_sha256,
            types::GENESIS_RECEIPT_HASH
        );
        for pair in ledger.windows(2) {
            assert_eq!(pair[0].prev_receipt_sha256, pair[1].receipt_sha256);
        }

        // 3. HTTP subpath (/holon + /holon/), B3 strict X-Forwarded-Proto & duplicate headers, and 429
        let security = Arc::new(
            HttpSecurityConfig::from_parts(
                Some("https://sandbox.example"),
                Some("alt.sandbox.example"),
                None,
                Some("127.0.0.1"),
                true,
                "/holon".to_string(),
                2,
                20,
            )
            .expect("valid security"),
        );
        let ui_config = Arc::new(UiConfig {
            base_path: "/holon".to_string(),
            umami_script_url: Some("/a/s.js".to_string()),
            umami_website_id: Some("00000000-0000-4000-8000-000000000001".to_string()),
        });
        let app = build_router(AppState {
            kernel: Arc::clone(&kernel),
            security,
            ui_config,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(serve_with_limits(listener, app, std::future::pending()));

        // GET /holon -> 308 redirect to /holon/
        let r_redir = send_raw_http(
            addr,
            "GET /holon HTTP/1.1\r\nHost: sandbox.example\r\nCF-Connecting-IP: 198.51.100.77\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_redir.starts_with("HTTP/1.1 308"), "got: {r_redir}");
        assert!(r_redir.to_ascii_lowercase().contains("location: /holon/"));

        // GET /holon/ -> 200 with escaped &lt;=100K, Umami tag, nonce-only script-src, security headers
        let r_ui = send_raw_http(
            addr,
            "GET /holon/ HTTP/1.1\r\nHost: sandbox.example\r\nCF-Connecting-IP: 198.51.100.77\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_ui.starts_with("HTTP/1.1 200"), "got: {r_ui}");
        assert!(r_ui.contains(r#"<meta name="pba-base-path" content="/holon">"#));
        assert!(r_ui.contains(r#"src="/a/s.js""#));
        assert!(r_ui.contains("BOUNDED SANDBOX (&lt;=100K)"));
        assert!(r_ui.contains("PUBLIC SANDBOX"));
        assert!(r_ui.to_ascii_lowercase().contains("x-frame-options: deny"));
        assert!(r_ui.to_ascii_lowercase().contains("referrer-policy: no-referrer"));

        let inv_body = r#"{"tenant_id":"northstar.example","actor_tenant_id":"northstar.example"}"#;

        // B3: Missing X-Forwarded-Proto on non-loopback POST -> 403 DENY_INSECURE_TRANSPORT
        let r_missing_xfp = send_raw_http(
            addr,
            &format!(
                "POST /holon/api/invoke HTTP/1.1\r\nHost: alt.sandbox.example\r\nOrigin: https://alt.sandbox.example\r\nCF-Connecting-IP: 198.51.100.81\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                inv_body.len(),
                inv_body
            ),
        )
        .await;
        assert!(r_missing_xfp.starts_with("HTTP/1.1 403"), "got: {r_missing_xfp}");
        assert!(r_missing_xfp.contains("DENY_INSECURE_TRANSPORT"));

        // B3: Duplicate X-Forwarded-Proto -> 403 DENY_INSECURE_TRANSPORT
        let r_dup_xfp = send_raw_http(
            addr,
            &format!(
                "POST /holon/api/invoke HTTP/1.1\r\nHost: sandbox.example\r\nOrigin: https://sandbox.example\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Proto: http\r\nCF-Connecting-IP: 198.51.100.82\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                inv_body.len(),
                inv_body
            ),
        )
        .await;
        assert!(r_dup_xfp.starts_with("HTTP/1.1 403"), "got: {r_dup_xfp}");
        assert!(r_dup_xfp.contains("DENY_INSECURE_TRANSPORT"));

        // B3: Non-UTF-8 X-Forwarded-Proto -> 403 DENY_INSECURE_TRANSPORT
        let mut bad_utf8_req = format!(
            "POST /holon/api/invoke HTTP/1.1\r\nHost: sandbox.example\r\nOrigin: https://sandbox.example\r\nCF-Connecting-IP: 198.51.100.83\r\nX-Forwarded-Proto: "
        )
        .into_bytes();
        bad_utf8_req.extend_from_slice(&[0xff, 0xfe]);
        bad_utf8_req.extend_from_slice(
            format!(
                "\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                inv_body.len(),
                inv_body
            )
            .as_bytes(),
        );
        let r_bad_utf8 = send_raw_http_bytes(addr, &bad_utf8_req).await;
        assert!(r_bad_utf8.starts_with("HTTP/1.1 403"), "got: {r_bad_utf8}");
        assert!(r_bad_utf8.contains("DENY_INSECURE_TRANSPORT"));

        // B3: Duplicate Origin -> 403 DENY_UNTRUSTED_ORIGIN
        let r_dup_orig = send_raw_http(
            addr,
            &format!(
                "POST /holon/api/invoke HTTP/1.1\r\nHost: sandbox.example\r\nOrigin: https://sandbox.example\r\nOrigin: https://evil.example\r\nX-Forwarded-Proto: https\r\nCF-Connecting-IP: 198.51.100.84\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                inv_body.len(),
                inv_body
            ),
        )
        .await;
        assert!(r_dup_orig.starts_with("HTTP/1.1 403"), "got: {r_dup_orig}");
        assert!(r_dup_orig.contains("DENY_UNTRUSTED_ORIGIN"));

        // B3: Origin http://localhost:8080 blocked when PBA_PUBLIC_ORIGIN=https://sandbox.example
        let r_loop_orig = send_raw_http(
            addr,
            &format!(
                "POST /holon/api/invoke HTTP/1.1\r\nHost: sandbox.example\r\nOrigin: http://localhost:8080\r\nX-Forwarded-Proto: https\r\nCF-Connecting-IP: 198.51.100.85\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                inv_body.len(),
                inv_body
            ),
        )
        .await;
        assert!(r_loop_orig.starts_with("HTTP/1.1 403"), "got: {r_loop_orig}");
        assert!(r_loop_orig.contains("DENY_UNTRUSTED_ORIGIN"));

        // Rate limit: 2 POSTs succeed for .88, 3rd -> 429 + Retry-After!
        for _ in 0..2 {
            let r_ok = send_raw_http(
                addr,
                &format!(
                    "POST /holon/api/invoke HTTP/1.1\r\nHost: sandbox.example\r\nOrigin: https://sandbox.example\r\nX-Forwarded-Proto: https\r\nCF-Connecting-IP: 198.51.100.88\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    inv_body.len(),
                    inv_body
                ),
            )
            .await;
            assert!(r_ok.starts_with("HTTP/1.1 200"), "got: {r_ok}");
        }

        let r_429 = send_raw_http(
            addr,
            &format!(
                "POST /holon/api/invoke HTTP/1.1\r\nHost: sandbox.example\r\nOrigin: https://sandbox.example\r\nX-Forwarded-Proto: https\r\nCF-Connecting-IP: 198.51.100.88\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                inv_body.len(),
                inv_body
            ),
        )
        .await;
        assert!(r_429.starts_with("HTTP/1.1 429"), "got: {r_429}");
        assert!(r_429.to_ascii_lowercase().contains("retry-after:"));
        assert!(r_429.contains("RATE_LIMIT_EXCEEDED"));

        // Different visitor IP (.89) is NOT blocked by .88's bucket
        let r_other_ip = send_raw_http(
            addr,
            &format!(
                "POST /api/invoke HTTP/1.1\r\nHost: sandbox.example\r\nOrigin: https://sandbox.example\r\nX-Forwarded-Proto: https\r\nCF-Connecting-IP: 198.51.100.89\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                inv_body.len(),
                inv_body
            ),
        )
        .await;
        assert!(r_other_ip.starts_with("HTTP/1.1 200"), "got: {r_other_ip}");

        // W3: Proxied /holon/healthz IS rate-limited (read budget = 2 * 6 = 12)
        let mut healthz_429 = false;
        for _ in 0..14 {
            let r_h = send_raw_http(
                addr,
                "GET /holon/healthz HTTP/1.1\r\nHost: sandbox.example\r\nCF-Connecting-IP: 198.51.100.90\r\nConnection: close\r\n\r\n",
            )
            .await;
            if r_h.starts_with("HTTP/1.1 429") {
                healthz_429 = true;
                break;
            }
        }
        assert!(healthz_429, "proxied /holon/healthz must be rate-limited");

        server.abort();
    }
}
