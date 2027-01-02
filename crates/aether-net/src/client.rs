// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! `wreq` HTTP/HTTPS client factory with Chrome 136 TLS + HTTP/2 impersonation, manual
//! SSRF-hardened redirect following, RFC 6265 cookie jar propagation, coherent
//! `Sec-Fetch-Site` headers, HTTP probing (`HEAD` -> `Range: bytes=0-0` -> `GET`),
//! anti-bot challenge detection, and Chrome-TLS host TTL cache.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aether_core::proxy::normalize_proxy_url;
use aether_core::security::{
    can_forward_cookies, cookie_domain_matches, cookie_path_matches, is_internal_host,
    is_internal_ip, is_loopback_host, is_loopback_ip, is_loopback_url, is_public_suffix,
    normalize_host_dots, parse_legacy_ipv4, redact_proxy_secrets, registrable_domain,
    sanitize_filename, validate_http_redirect,
};
use futures::StreamExt;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use parking_lot::Mutex;
use percent_encoding::percent_decode_str;
use regex::Regex;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex as AsyncMutex;
use url::Url;
use wreq::tls::TlsVersion;
use wreq::tls::session::{Key as TlsSessionKey, TlsSession, TlsSessionCache};
use wreq::tls::trust::{CertStore, Certificate};
use wreq_util::{Emulation, Platform, Profile};

use crate::{DEFAULT_USER_AGENT, MAX_REDIRECT_HOPS, NetError, NetResult};

const CHROME_TLS_CACHE_DEFAULT_TTL_SECS: u64 = 1800;
const CHROME_TLS_CACHE_CAP: usize = 128;
const DNS_CACHE_CAP: usize = 512;
const DNS_POSITIVE_TTL: Duration = Duration::from_secs(60);
const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(1);
const CLIENT_POOL_CAP: usize = 64;

const NAV_ONLY_HEADER_KEYS: &[&str] = &[
    "sec-fetch-user",
    "upgrade-insecure-requests",
    "sec-fetch-mode",
    "sec-fetch-dest",
];

// ── Chrome-TLS Host TTL Cache (1800s TTL, cap 128) ─────────────────────────────────────────

struct ChromeTlsCache {
    order: VecDeque<String>,
    entries: HashMap<String, Instant>,
}

impl ChromeTlsCache {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(CHROME_TLS_CACHE_CAP),
            entries: HashMap::with_capacity(CHROME_TLS_CACHE_CAP),
        }
    }

    fn normalize_key(host_or_url: &str) -> String {
        let s = host_or_url.trim();
        if s.is_empty() {
            return String::new();
        }
        if s.contains("://") {
            Url::parse(s)
                .ok()
                .and_then(|u| u.host_str().map(normalize_host_dots))
                .unwrap_or_default()
        } else {
            normalize_host_dots(s)
        }
    }

    fn mark(&mut self, host_or_url: &str, ttl: Duration) {
        let key = Self::normalize_key(host_or_url);
        if key.is_empty() {
            return;
        }
        let now = Instant::now();
        let exp = now + ttl.max(Duration::from_secs(30));

        // Prune expired entries if at capacity
        if self.entries.len() >= CHROME_TLS_CACHE_CAP && !self.entries.contains_key(&key) {
            self.entries.retain(|_, &mut v| v > now);
            self.order.retain(|k| self.entries.contains_key(k));
            while self.entries.len() >= CHROME_TLS_CACHE_CAP {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        if !self.entries.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, exp);
    }

    fn is_marked(&mut self, host_or_url: &str) -> bool {
        let key = Self::normalize_key(host_or_url);
        if key.is_empty() {
            return false;
        }
        let now = Instant::now();
        if let Some(&exp) = self.entries.get(&key) {
            if exp > now {
                return true;
            }
            self.entries.remove(&key);
            self.order.retain(|k| k != &key);
        }
        false
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

fn chrome_tls_cache() -> &'static Mutex<ChromeTlsCache> {
    static CACHE: OnceLock<Mutex<ChromeTlsCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ChromeTlsCache::new()))
}

/// Record a host/URL as requiring Chrome-TLS impersonation for the default 1800s TTL (cap 128).
pub fn mark_chrome_tls_host(host_or_url: &str) {
    mark_chrome_tls_host_ttl(
        host_or_url,
        Duration::from_secs(CHROME_TLS_CACHE_DEFAULT_TTL_SECS),
    );
}

/// Record a host/URL in the Chrome-TLS cache with an explicit TTL.
pub fn mark_chrome_tls_host_ttl(host_or_url: &str, ttl: Duration) {
    chrome_tls_cache().lock().mark(host_or_url, ttl);
}

/// Return true if `host_or_url` is currently active in the Chrome-TLS cache.
pub fn is_chrome_tls_host(host_or_url: &str) -> bool {
    chrome_tls_cache().lock().is_marked(host_or_url)
}

/// Clear all cached Chrome-TLS host entries.
pub fn clear_chrome_tls_hosts() {
    chrome_tls_cache().lock().clear();
}

// ── Client Builder Configuration ───────────────────────────────────────────────────────────

/// Builder configuration for constructing an SSRF-safe, browser-TLS impersonating `wreq::Client`.
#[derive(Clone)]
pub struct HttpClientConfig {
    pub proxy_url: Option<String>,
    pub local_address: Option<String>,
    pub connect_timeout: Duration,
    pub read_timeout: Option<Duration>,
    pub timeout: Option<Duration>,
    pub chrome_tls: bool,
    pub identity_encoding: bool,
    pub pool_max_idle_per_host: usize,
    pub trust_env_proxy: bool,
    /// When `true`, force strictly HTTP/1.1 (`http1_only()` + `http2(false)` on TLS emulation)
    /// so parallel multi-chunk workers open genuinely independent TCP sockets instead of
    /// multiplexing onto a single HTTP/2 connection.
    pub force_http1: bool,
    /// Optional `User-Agent` hint used to infer the matching browser TLS profile
    /// (`Profile::Safari18` for Safari UAs without Chrome/Chromium; `Profile::Chrome136` otherwise).
    pub user_agent: Option<String>,
}

impl fmt::Debug for HttpClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_proxy = self
            .proxy_url
            .as_deref()
            .map(|p| redact_proxy_secrets(p, &[]));
        f.debug_struct("HttpClientConfig")
            .field("proxy_url", &safe_proxy)
            .field("local_address", &self.local_address)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("timeout", &self.timeout)
            .field("chrome_tls", &self.chrome_tls)
            .field("identity_encoding", &self.identity_encoding)
            .field("pool_max_idle_per_host", &self.pool_max_idle_per_host)
            .field("trust_env_proxy", &self.trust_env_proxy)
            .field("force_http1", &self.force_http1)
            .field("user_agent", &self.user_agent)
            .finish()
    }
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            proxy_url: None,
            local_address: None,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Some(Duration::from_secs(30)),
            timeout: None,
            chrome_tls: true,
            identity_encoding: true,
            pool_max_idle_per_host: 32,
            trust_env_proxy: false,
            force_http1: false,
            user_agent: None,
        }
    }
}

impl HttpClientConfig {
    /// Configure for a given target URL, automatically bypassing proxy/local_address for loopback targets.
    pub fn for_target(
        target_url: &str,
        proxy_url: Option<&str>,
        local_address: Option<&str>,
    ) -> Self {
        let loopback = !target_url.is_empty() && is_loopback_url(target_url);
        let raw_proxy = proxy_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            proxy_url: if loopback { None } else { raw_proxy.clone() },
            local_address: if loopback || raw_proxy.is_some() {
                None
            } else {
                local_address
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            },
            ..Self::default()
        }
    }
}

/// Infer the appropriate `wreq_util::Profile` from an optional `User-Agent` header.
///
/// Safari UAs (containing `Safari/` without `Chrome/`, `Chromium/`, `CriOS/`, `Edg/`, `OPR/`,
/// `Firefox/`, or `FxiOS/`) map to `Profile::Safari18`; all other UAs default to
/// `Profile::Chrome136`.
pub fn infer_tls_profile(user_agent: Option<&str>) -> Profile {
    let Some(ua) = user_agent.map(str::trim).filter(|s| !s.is_empty()) else {
        return Profile::Chrome136;
    };
    let low = ua.to_ascii_lowercase();
    let is_safari = low.contains("safari/")
        && !low.contains("chrome/")
        && !low.contains("chromium/")
        && !low.contains("crios/")
        && !low.contains("edg/")
        && !low.contains("edga/")
        && !low.contains("edgios/")
        && !low.contains("opr/")
        && !low.contains("firefox/")
        && !low.contains("fxios/");
    if is_safari {
        Profile::Safari18
    } else {
        Profile::Chrome136
    }
}

fn tls_profile_tag(chrome_tls: bool, user_agent: Option<&str>) -> &'static str {
    if !chrome_tls {
        return "none";
    }
    match infer_tls_profile(user_agent) {
        Profile::Safari18 => "safari18",
        _ => "chrome136",
    }
}

// ── Single-Flight 60s Positive / 1s Negative Bounded LRU DNS Cache ─────────────────────────

#[derive(Clone)]
enum DnsCacheOutcome {
    Positive(Vec<IpAddr>),
    Negative { message: String, is_ssrf: bool },
}

struct DnsCacheEntry {
    outcome: DnsCacheOutcome,
    expires_at: Instant,
}

struct DnsCacheState {
    order: VecDeque<String>,
    entries: HashMap<String, DnsCacheEntry>,
    in_flight: HashMap<String, Arc<AsyncMutex<()>>>,
}

impl DnsCacheState {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(DNS_CACHE_CAP),
            entries: HashMap::with_capacity(DNS_CACHE_CAP),
            in_flight: HashMap::new(),
        }
    }

    fn touch(&mut self, key: &str) {
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        self.order.push_back(key.to_string());
    }

    fn get(&mut self, key: &str, now: Instant) -> Option<DnsCacheOutcome> {
        let expired = match self.entries.get(key) {
            Some(entry) if entry.expires_at > now => false,
            Some(_) => true,
            None => return None,
        };
        if expired {
            self.entries.remove(key);
            self.order.retain(|k| k != key);
            return None;
        }
        let outcome = self.entries.get(key).map(|e| e.outcome.clone());
        self.touch(key);
        outcome
    }

    fn insert(&mut self, key: String, outcome: DnsCacheOutcome, ttl: Duration, now: Instant) {
        if self.entries.len() >= DNS_CACHE_CAP && !self.entries.contains_key(&key) {
            self.entries.retain(|_, v| v.expires_at > now);
            self.order.retain(|k| self.entries.contains_key(k));
            while self.entries.len() >= DNS_CACHE_CAP {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.touch(&key);
        self.entries.insert(
            key,
            DnsCacheEntry {
                outcome,
                expires_at: now + ttl,
            },
        );
    }

    fn promote_working_ip(&mut self, host: &str, ip: IpAddr) {
        let key = normalize_dns_key(host);
        if key.is_empty() {
            return;
        }
        let now = Instant::now();
        let promoted = if let Some(entry) = self.entries.get_mut(&key) {
            if entry.expires_at <= now {
                false
            } else if let DnsCacheOutcome::Positive(ref mut ips) = entry.outcome {
                if let Some(pos) = ips.iter().position(|&x| x == ip) {
                    if pos > 0 {
                        let chosen = ips.remove(pos);
                        ips.insert(0, chosen);
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };
        if promoted {
            self.touch(&key);
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

fn dns_cache() -> &'static Mutex<DnsCacheState> {
    static CACHE: OnceLock<Mutex<DnsCacheState>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(DnsCacheState::new()))
}

fn normalize_dns_key(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    normalize_host_dots(unbracketed)
}

/// Promote a known-working `ip` to the front of the cached DNS address list for `host`.
pub fn promote_working_ip(host: &str, ip: IpAddr) {
    dns_cache().lock().promote_working_ip(host, ip);
}

/// Clear all positive and negative entries from the process-wide SSRF-safe DNS cache.
pub fn clear_dns_cache() {
    dns_cache().lock().clear();
}

#[cfg(test)]
pub(crate) fn seed_dns_cache_entry_for_test(host: &str, ip: IpAddr) {
    let key = normalize_dns_key(host);
    dns_cache().lock().insert(
        key,
        DnsCacheOutcome::Positive(vec![ip]),
        DNS_POSITIVE_TTL,
        Instant::now(),
    );
}

#[cfg(test)]
pub(crate) fn dns_cache_contains_for_test(host: &str) -> bool {
    let key = normalize_dns_key(host);
    dns_cache().lock().entries.contains_key(&key)
}

struct DnsFlightCleanup {
    key: String,
    lock: Arc<AsyncMutex<()>>,
}

impl Drop for DnsFlightCleanup {
    fn drop(&mut self) {
        let mut cache = dns_cache().lock();
        if let Some(existing) = cache.in_flight.get(&self.key)
            && Arc::ptr_eq(existing, &self.lock)
            && Arc::strong_count(existing) <= 2
        {
            cache.in_flight.remove(&self.key);
        }
    }
}

/// Fast-path check for whether any ambient HTTP/HTTPS/ALL proxy environment variable is non-empty.
#[inline]
fn has_any_env_proxy_var() -> bool {
    [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .any(|var| std::env::var_os(var).is_some_and(|v| !v.is_empty()))
}

/// Collect normalized lowercase hostnames of any active ambient environment proxy variables
/// (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, lowercase variants) so `trust_env_proxy = true`
/// can resolve hostname-based corporate/LAN proxies while still blocking SSRF on target hosts.
fn collect_env_proxy_hosts() -> std::collections::HashSet<String> {
    let mut hosts = std::collections::HashSet::new();
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        let Ok(raw) = std::env::var(var) else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = Url::parse(trimmed)
            .ok()
            .filter(|u| u.host_str().is_some())
            .or_else(|| normalize_proxy_url(trimmed).and_then(|u| Url::parse(&u).ok()));
        if let Some(u) = parsed
            && let Some(h) = u.host_str()
        {
            let norm = normalize_dns_key(h);
            if !norm.is_empty() {
                hosts.insert(norm);
            }
        }
    }
    hosts
}

/// Deterministic fingerprint of ambient proxy environment variables so pooled clients with
/// `trust_env_proxy = true` never serve stale proxy settings or resolver allowlists after env changes.
fn collect_env_proxy_fingerprint() -> String {
    let mut hasher = Sha256::new();
    let mut any = false;
    for var in [
        "ALL_PROXY",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "all_proxy",
        "https_proxy",
        "http_proxy",
        "no_proxy",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                any = true;
                hasher.update(var.as_bytes());
                hasher.update(b"=");
                hasher.update(trimmed.as_bytes());
                hasher.update([0u8]);
            }
        }
    }
    if any {
        hex::encode(hasher.finalize())
    } else {
        String::new()
    }
}

#[derive(Debug, Clone)]
struct EnvProxySsrfSafeResolver {
    allow_proxy_hosts: Arc<std::collections::HashSet<String>>,
}

async fn resolve_host_with_env_proxy_allowlist(
    host: &str,
    allow_proxy_hosts: &std::collections::HashSet<String>,
) -> Result<Vec<SocketAddr>, std::io::Error> {
    let key = normalize_dns_key(host);
    if allow_proxy_hosts.contains(&key) {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 0)).await?.collect();
        if addrs.is_empty() {
            return Err(std::io::Error::other(format!(
                "DNS lookup returned no addresses for proxy host {host}"
            )));
        }
        return Ok(addrs);
    }
    resolve_host_ssrf_cached(host).await
}

impl wreq::dns::Resolve for EnvProxySsrfSafeResolver {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        let host = name.as_str().to_string();
        let allow = Arc::clone(&self.allow_proxy_hosts);
        Box::pin(async move {
            let addrs = resolve_host_with_env_proxy_allowlist(&host, &allow)
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let iter: wreq::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Custom `wreq::dns::Resolve` implementation with a process-wide bounded (512-entry)
/// single-flight 60s positive / 1s negative LRU DNS cache that eliminates DNS-rebinding TOCTOU
/// by validating every resolved IP address BEFORE caching or returning, and failing closed on
/// lookup errors, empty results, or internal/private IPs for non-loopback hostnames.
#[derive(Debug, Clone, Default)]
pub struct SsrfSafeResolver;

fn validate_resolved_addrs(host: &str, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, String> {
    if addrs.is_empty() {
        return Err(format!("DNS lookup returned no addresses for {host}"));
    }
    let allow_loopback = is_loopback_host(host);
    for addr in &addrs {
        if allow_loopback {
            if !is_loopback_ip(addr.ip()) {
                return Err(format!(
                    "SSRF blocked: loopback host {host} resolved to non-loopback IP {}",
                    addr.ip()
                ));
            }
        } else if is_internal_ip(addr.ip()) {
            return Err(format!(
                "SSRF blocked: remote host {host} resolved to internal IP {}",
                addr.ip()
            ));
        }
    }
    Ok(addrs)
}

fn outcome_to_dns_result(outcome: DnsCacheOutcome) -> Result<Vec<SocketAddr>, std::io::Error> {
    match outcome {
        DnsCacheOutcome::Positive(ips) => {
            Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
        }
        DnsCacheOutcome::Negative { message, is_ssrf } => {
            let kind = if is_ssrf {
                std::io::ErrorKind::PermissionDenied
            } else {
                std::io::ErrorKind::Other
            };
            Err(std::io::Error::new(kind, message))
        }
    }
}

async fn resolve_host_ssrf_cached(host: &str) -> Result<Vec<SocketAddr>, std::io::Error> {
    let key = normalize_dns_key(host);
    if key.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "DNS lookup failed for empty hostname",
        ));
    }

    // Fast path for raw IP literals (validated directly without caching)
    if let Ok(ip) = key.parse::<IpAddr>() {
        return validate_resolved_addrs(&key, vec![SocketAddr::new(ip, 0)])
            .map_err(|msg| std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
    }

    // Fast cache hit
    if let Some(hit) = dns_cache().lock().get(&key, Instant::now()) {
        return outcome_to_dns_result(hit);
    }

    // Single-flight per-host deduplication
    let flight_lock = {
        let mut cache = dns_cache().lock();
        if let Some(hit) = cache.get(&key, Instant::now()) {
            return outcome_to_dns_result(hit);
        }
        cache
            .in_flight
            .entry(key.clone())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    };
    // Move `flight_lock` directly into `cleanup` so no extra stack Arc keeps
    // `Arc::strong_count` >= 3 during `DnsFlightCleanup::drop`.
    let cleanup = DnsFlightCleanup {
        key: key.clone(),
        lock: flight_lock,
    };
    let _flight_guard = cleanup.lock.lock().await;

    // Re-check cache after acquiring single-flight lock
    if let Some(hit) = dns_cache().lock().get(&key, Instant::now()) {
        return outcome_to_dns_result(hit);
    }

    let lookup_res: std::io::Result<Vec<SocketAddr>> = tokio::net::lookup_host((key.as_str(), 0))
        .await
        .map(Iterator::collect);
    let now = Instant::now();
    match lookup_res {
        Ok(raw_addrs) => {
            let mut seen = HashSet::new();
            let deduped: Vec<SocketAddr> = raw_addrs
                .into_iter()
                .filter(|sa| seen.insert(sa.ip()))
                .map(|sa| SocketAddr::new(sa.ip(), 0))
                .collect();
            match validate_resolved_addrs(&key, deduped) {
                Ok(validated) => {
                    let ips: Vec<IpAddr> = validated.iter().map(SocketAddr::ip).collect();
                    dns_cache().lock().insert(
                        key,
                        DnsCacheOutcome::Positive(ips),
                        DNS_POSITIVE_TTL,
                        now,
                    );
                    Ok(validated)
                }
                Err(msg) => {
                    let is_ssrf = msg.contains("SSRF blocked:");
                    let outcome = DnsCacheOutcome::Negative {
                        message: msg,
                        is_ssrf,
                    };
                    dns_cache()
                        .lock()
                        .insert(key, outcome.clone(), DNS_NEGATIVE_TTL, now);
                    outcome_to_dns_result(outcome)
                }
            }
        }
        Err(e) => {
            let outcome = DnsCacheOutcome::Negative {
                message: format!("DNS lookup failed for {host}: {e}"),
                is_ssrf: false,
            };
            dns_cache()
                .lock()
                .insert(key, outcome.clone(), DNS_NEGATIVE_TTL, now);
            outcome_to_dns_result(outcome)
        }
    }
}

impl wreq::dns::Resolve for SsrfSafeResolver {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let validated = resolve_host_ssrf_cached(&host)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            let iter: wreq::dns::Addrs = Box::new(validated.into_iter());
            Ok(iter)
        })
    }
}

// ── Custom CA Environment Support (`SSL_CERT_FILE` / `SSL_CERT_DIR`) ───────────────────────

const CERT_STORE_CACHE_CAP: usize = 16;

#[cfg(test)]
static CUSTOM_CERT_DISK_READS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct CertStoreCache {
    order: VecDeque<String>,
    entries: HashMap<String, Option<CertStore>>,
}

impl CertStoreCache {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(CERT_STORE_CACHE_CAP),
            entries: HashMap::with_capacity(CERT_STORE_CACHE_CAP),
        }
    }

    fn get(&mut self, fp: &str) -> Option<Option<CertStore>> {
        let hit = self.entries.get(fp).cloned()?;
        if let Some(pos) = self.order.iter().position(|k| k == fp) {
            self.order.remove(pos);
        }
        self.order.push_back(fp.to_string());
        Some(hit)
    }

    fn insert(&mut self, fp: String, store: Option<CertStore>) {
        if self.entries.len() >= CERT_STORE_CACHE_CAP
            && !self.entries.contains_key(&fp)
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        if let Some(pos) = self.order.iter().position(|k| k == &fp) {
            self.order.remove(pos);
        }
        self.order.push_back(fp.clone());
        self.entries.insert(fp, store);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

fn cert_store_cache() -> &'static Mutex<CertStoreCache> {
    static CACHE: OnceLock<Mutex<CertStoreCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(CertStoreCache::new()))
}

fn collect_custom_env_cert_paths() -> (Vec<std::path::PathBuf>, String) {
    let cert_file = std::env::var("SSL_CERT_FILE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cert_dir = std::env::var("SSL_CERT_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if cert_file.is_none() && cert_dir.is_none() {
        return (Vec::new(), String::new());
    }

    let mut candidate_paths: Vec<std::path::PathBuf> = Vec::new();
    if let Some(f) = cert_file {
        candidate_paths.push(std::path::PathBuf::from(f));
    }
    if let Some(d) = cert_dir
        && let Ok(entries) = std::fs::read_dir(&d)
    {
        let mut dir_paths: Vec<std::path::PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        dir_paths.sort();
        candidate_paths.extend(dir_paths);
    }

    let mut existing_paths: Vec<std::path::PathBuf> = Vec::new();
    let mut fp_hasher = Sha256::new();
    for path in candidate_paths {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > 16 * 1024 * 1024 {
            continue;
        }
        fp_hasher.update(path.to_string_lossy().as_bytes());
        fp_hasher.update([0u8]);
        fp_hasher.update(meta.len().to_le_bytes());
        if let Ok(mtime) = meta.modified()
            && let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH)
        {
            fp_hasher.update(dur.as_secs().to_le_bytes());
            fp_hasher.update(dur.subsec_nanos().to_le_bytes());
        }
        // Include inode + ctime on Unix so in-place edits or atomic replacements that
        // preserve size + mtime still invalidate the cached CertStore without extra disk reads.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            fp_hasher.update(meta.dev().to_le_bytes());
            fp_hasher.update(meta.ino().to_le_bytes());
            fp_hasher.update(meta.ctime().to_le_bytes());
            fp_hasher.update(meta.ctime_nsec().to_le_bytes());
        }
        fp_hasher.update([1u8]);
        existing_paths.push(path);
    }

    if existing_paths.is_empty() {
        return (Vec::new(), String::new());
    }
    (existing_paths, hex::encode(fp_hasher.finalize()))
}

fn load_or_cached_custom_env_cert_store(
    paths: &[std::path::PathBuf],
    fingerprint: &str,
) -> Option<CertStore> {
    if fingerprint.is_empty() || paths.is_empty() {
        return None;
    }
    if let Some(cached) = cert_store_cache().lock().get(fingerprint) {
        return cached;
    }

    let built = build_custom_env_cert_store_from_paths(paths);
    let mut cache = cert_store_cache().lock();
    if let Some(existing) = cache.get(fingerprint) {
        return existing;
    }
    cache.insert(fingerprint.to_string(), built.clone());
    built
}

fn build_custom_env_cert_store_from_paths(paths: &[std::path::PathBuf]) -> Option<CertStore> {
    let mut parsed_certs: Vec<Certificate> = Vec::new();
    for path in paths {
        #[cfg(test)]
        CUSTOM_CERT_DISK_READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        if bytes.is_empty() || bytes.len() > 16 * 1024 * 1024 {
            continue;
        }
        if let Ok(stack) = Certificate::stack_from_pem(&bytes)
            && !stack.is_empty()
        {
            parsed_certs.extend(stack);
        }
    }

    // If no valid PEM certificates were found in SSL_CERT_FILE / SSL_CERT_DIR,
    // cleanly skip overriding wreq's built-in webpki-roots store instead of failing closed.
    if parsed_certs.is_empty() {
        return None;
    }

    // Always include Mozilla's compiled-in WebPKI roots alongside custom env CAs and
    // standard system CA bundles so setting `SSL_CERT_FILE` on Windows or minimal Linux
    // NEVER breaks normal public HTTPS verification!
    let mut all_certs: Vec<Certificate> =
        Vec::with_capacity(parsed_certs.len() + webpki_root_certs::TLS_SERVER_ROOT_CERTS.len());
    all_certs.extend(parsed_certs);
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = Certificate::from_der(der.as_ref()) {
            all_certs.push(cert);
        }
    }

    #[cfg(unix)]
    let system_bundles: &[&str] = &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    #[cfg(not(unix))]
    let system_bundles: &[&str] = &[];

    for sys_path in system_bundles {
        if let Ok(bytes) = std::fs::read(sys_path)
            && let Ok(stack) = Certificate::stack_from_pem(&bytes)
        {
            all_certs.extend(stack);
            break;
        }
    }

    // Pass all pre-parsed Certificate values in a single `add_der_certs` call so any duplicate
    // CA certs between system bundles and webpki-root-certs are skipped without failing build().
    CertStore::builder()
        .set_default_paths()
        .add_der_certs(all_certs.clone())
        .build()
        .or_else(|_| CertStore::builder().add_der_certs(all_certs).build())
        .ok()
}

fn build_browser_emulation(
    profile: Profile,
    platform: Platform,
    force_http1: bool,
) -> wreq::Emulation {
    let mut emu = wreq::IntoEmulation::into_emulation(
        Emulation::builder()
            .profile(profile)
            .platform(platform)
            .http2(!force_http1)
            .headers(false)
            .build(),
    );
    // Strip ALPS (`h2`) when forcing HTTP/1.1 so ALPN=`http/1.1` never pairs with ALPS=`h2`.
    if force_http1 {
        if let Some(ref mut tls_opts) = emu.tls_options {
            tls_opts.alps_protocols = None;
            tls_opts.alps_use_new_codepoint = false;
        }
    } else if let Some(ref mut h2_opts) = emu.http2_options {
        // Keep Chrome/Safari initial SETTINGS intact while enabling dynamic BDP window scaling
        // so single-stream HTTP/2 transfers are not capped by a fixed 6 MiB window on high-RTT links.
        h2_opts.adaptive_window = true;
    }
    emu
}

const TLS_SESSION_MAX_KEYS: usize = 256;
const TLS_SESSION_PER_KEY_CAP: usize = 8;

/// Generic bounded two-level LRU store preventing unbounded outer host/proxy-key growth
/// while keeping single-use pop semantics when requested.
struct BoundedSessionStore<K, V> {
    max_keys: usize,
    per_key_cap: usize,
    key_order: VecDeque<K>,
    entries: HashMap<K, VecDeque<V>>,
}

impl<K: Eq + std::hash::Hash + Clone, V: PartialEq + Clone> BoundedSessionStore<K, V> {
    fn new(max_keys: usize, per_key_cap: usize) -> Self {
        Self {
            max_keys: max_keys.max(1),
            per_key_cap: per_key_cap.max(1),
            key_order: VecDeque::with_capacity(max_keys.min(256)),
            entries: HashMap::with_capacity(max_keys.min(256)),
        }
    }

    fn touch_key(&mut self, key: &K) {
        self.key_order.retain(|k| k != key);
        self.key_order.push_back(key.clone());
    }

    fn put(&mut self, key: K, val: V) {
        if let Some(q) = self.entries.get_mut(&key) {
            q.retain(|existing| existing != &val);
            while q.len() >= self.per_key_cap {
                q.pop_front();
            }
            q.push_back(val);
            self.touch_key(&key);
            return;
        }
        while self.entries.len() >= self.max_keys {
            if let Some(oldest) = self.key_order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        let mut q = VecDeque::with_capacity(self.per_key_cap.min(8));
        q.push_back(val);
        self.key_order.push_back(key.clone());
        self.entries.insert(key, q);
    }

    fn pop_if<F>(&mut self, key: &K, single_use: F) -> Option<V>
    where
        F: FnOnce(&V) -> bool,
    {
        let (val, should_remove_key) = {
            let q = self.entries.get_mut(key)?;
            let front = q.front()?.clone();
            let remove_entry = if single_use(&front) {
                q.pop_front();
                q.is_empty()
            } else {
                false
            };
            (front, remove_entry)
        };
        if should_remove_key {
            self.entries.remove(key);
            self.key_order.retain(|k| k != key);
        } else {
            self.touch_key(key);
        }
        Some(val)
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.key_order.clear();
    }

    #[cfg(test)]
    fn key_len(&self) -> usize {
        self.entries.len()
    }
}

/// Clearable process-wide TLS session ticket cache shared across HTTP/2 and HTTP/1.1 clients
/// with a bounded outer key LRU so rotating proxy/Tor credentials never leak unboundedly.
struct SharedTlsSessionCache {
    inner: Mutex<BoundedSessionStore<TlsSessionKey, TlsSession>>,
}

impl SharedTlsSessionCache {
    fn new(max_keys: usize, per_key_cap: usize) -> Self {
        Self {
            inner: Mutex::new(BoundedSessionStore::new(max_keys, per_key_cap)),
        }
    }

    fn clear(&self) {
        self.inner.lock().clear();
    }
}

impl TlsSessionCache for SharedTlsSessionCache {
    fn put(&self, key: TlsSessionKey, session: TlsSession) {
        self.inner.lock().put(key, session);
    }

    fn pop(&self, key: &TlsSessionKey) -> Option<TlsSession> {
        self.inner
            .lock()
            .pop_if(key, |s| s.protocol_version() == TlsVersion::TLS_1_3)
    }
}

fn shared_tls_session_cache() -> Arc<SharedTlsSessionCache> {
    static CACHE: OnceLock<Arc<SharedTlsSessionCache>> = OnceLock::new();
    Arc::clone(CACHE.get_or_init(|| {
        Arc::new(SharedTlsSessionCache::new(
            TLS_SESSION_MAX_KEYS,
            TLS_SESSION_PER_KEY_CAP,
        ))
    }))
}

/// Build a `wreq::Client` with browser TLS impersonation (Chrome 136 / Safari 18 inferred from
/// `user_agent`), optional `force_http1` (`http1_only()` + `http2(false)` + ALPS stripped),
/// `redirect::Policy::none()`, optional proxy (`wreq::Proxy::all`), optional IPv4/IPv6
/// `local_address`, SSRF-hardened cached DNS resolution for direct connections, optional
/// `SSL_CERT_FILE`/`SSL_CERT_DIR` custom CAs, shared TLS session ticket cache, and clean
/// streaming defaults.
pub fn build_http_client(cfg: &HttpClientConfig) -> NetResult<wreq::Client> {
    let (paths, fp) = collect_custom_env_cert_paths();
    let custom_store = load_or_cached_custom_env_cert_store(&paths, &fp);
    build_http_client_with_cert_store(cfg, custom_store)
}

fn build_http_client_with_cert_store(
    cfg: &HttpClientConfig,
    custom_store: Option<CertStore>,
) -> NetResult<wreq::Client> {
    let mut builder = wreq::Client::builder();

    // Apply browser TLS impersonation FIRST (before fine-tuning HTTP/1/2 & timeout options).
    // Disable built-in default navigation headers so we manage headers coherently per request.
    if cfg.chrome_tls {
        let profile = infer_tls_profile(cfg.user_agent.as_deref());
        let platform = if matches!(profile, Profile::Safari18) {
            Platform::MacOS
        } else if cfg!(windows) {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::MacOS
        } else {
            Platform::Linux
        };
        let emu = build_browser_emulation(profile, platform, cfg.force_http1);
        builder = builder.emulation(emu);
    } else if !cfg.force_http1 {
        // Note: `Http2Options::builder().adaptive_window(true)` resets initial window sizes
        // down to 64 KiB (RFC 7540 SPEC_WINDOW_SIZE). Set large BDP-friendly windows first
        // and enable adaptive scaling directly on the built struct.
        let mut h2_opts = wreq::http2::Http2Options::builder()
            .initial_window_size(6 * 1024 * 1024)
            .initial_connection_window_size(16 * 1024 * 1024)
            .max_frame_size(64 * 1024)
            .build();
        h2_opts.adaptive_window = true;
        builder = builder.http2_options(h2_opts);
    }

    if cfg.force_http1 {
        builder = builder.http1_only().http1_options(
            wreq::http1::Http1Options::builder()
                .read_buf_exact_size(Some(256 * 1024))
                .build(),
        );
    } else if cfg.identity_encoding {
        // Streaming HTTP/1.1 connections (single-stream, MEGA, probes) also benefit from
        // 256 KiB read buffers instead of hyper's 8 KiB ramp-up default.
        builder = builder.http1_options(
            wreq::http1::Http1Options::builder()
                .read_buf_exact_size(Some(256 * 1024))
                .build(),
        );
    }

    if let Some(store) = custom_store {
        builder = builder.tls_cert_store(store);
    }

    // Always disable automatic redirects: we follow manually with SSRF & cookie guards.
    builder = builder
        .tls_session_cache(shared_tls_session_cache())
        .redirect(wreq::redirect::Policy::none())
        .referer(false)
        .connect_timeout(cfg.connect_timeout)
        .pool_max_idle_per_host(cfg.pool_max_idle_per_host)
        .tcp_nodelay(true)
        .tcp_happy_eyeballs_timeout(Some(Duration::from_millis(150)))
        .tcp_keepalive(Some(Duration::from_secs(15)))
        .tcp_keepalive_interval(Some(Duration::from_secs(5)))
        .tcp_keepalive_retries(Some(3));

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    {
        builder = builder.tcp_user_timeout(Some(Duration::from_secs(20)));
    }

    // Leave Windows TCP receive buffer unset so Windows 10/11 Receive Window Auto-Tuning
    // scales dynamically up to 16 MiB on high-BDP links (setting SO_RCVBUF disables it).

    if let Some(rt) = cfg.read_timeout {
        builder = builder.read_timeout(rt);
    }
    if let Some(tot) = cfg.timeout {
        builder = builder.timeout(tot);
    }
    if cfg.identity_encoding {
        builder = builder.no_gzip().no_brotli().no_zstd().no_deflate();
    }

    let mut proxy_configured = false;
    if let Some(raw_proxy) = cfg
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let Some(norm) = normalize_proxy_url(raw_proxy) else {
            return Err(NetError::ProxyTransport(
                "Invalid proxy URL configured (refusing fail-open direct fallback)".into(),
            ));
        };
        let proxy = wreq::Proxy::all(&norm)
            .map_err(|e| NetError::ProxyTransport(redact_proxy_secrets(&e.to_string(), &[])))?;
        builder = builder.no_proxy().proxy(proxy);
        proxy_configured = true;
    } else {
        if !cfg.trust_env_proxy {
            builder = builder.no_proxy();
        }
        if let Some(local_str) = cfg.local_address.as_deref() {
            let clean = local_str.trim().trim_matches(|c| c == '[' || c == ']');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                builder = builder.local_address(ip);
            }
        }
    }

    if !proxy_configured {
        if cfg.trust_env_proxy {
            let env_hosts = collect_env_proxy_hosts();
            if env_hosts.is_empty() {
                builder = builder.dns_resolver(SsrfSafeResolver);
            } else {
                builder = builder.dns_resolver(EnvProxySsrfSafeResolver {
                    allow_proxy_hosts: Arc::new(env_hosts),
                });
            }
        } else {
            builder = builder.dns_resolver(SsrfSafeResolver);
        }
    }

    builder.build().map_err(|e| {
        let msg = redact_proxy_secrets(&e.to_string(), &[]);
        if proxy_configured {
            NetError::ProxyTransport(msg)
        } else {
            NetError::Other(format!("Failed to build HTTP client: {msg}"))
        }
    })
}

// ── Shared Pooled `wreq::Client` Cache ─────────────────────────────────────────────────────

#[derive(Clone, PartialEq, Eq, Hash)]
struct ClientPoolKey {
    proxy_url: Option<String>,
    local_address: Option<String>,
    chrome_tls: bool,
    identity_encoding: bool,
    force_http1: bool,
    trust_env_proxy: bool,
    env_proxy_fingerprint: String,
    pool_max_idle_per_host: usize,
    accept_invalid_certs: bool,
    ca_fingerprint: String,
    tls_profile: &'static str,
    connect_timeout_ms: u128,
    read_timeout_ms: Option<u128>,
    timeout_ms: Option<u128>,
}

struct ClientPoolCache {
    order: VecDeque<ClientPoolKey>,
    entries: HashMap<ClientPoolKey, wreq::Client>,
}

impl ClientPoolCache {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(CLIENT_POOL_CAP),
            entries: HashMap::with_capacity(CLIENT_POOL_CAP),
        }
    }

    fn get(&mut self, key: &ClientPoolKey) -> Option<wreq::Client> {
        let client = self.entries.get(key).cloned()?;
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        self.order.push_back(key.clone());
        Some(client)
    }

    fn insert(&mut self, key: ClientPoolKey, client: wreq::Client) {
        if self.entries.len() >= CLIENT_POOL_CAP
            && !self.entries.contains_key(&key)
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        if let Some(pos) = self.order.iter().position(|k| k == &key) {
            self.order.remove(pos);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, client);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

fn client_pool_cache() -> &'static Mutex<ClientPoolCache> {
    static POOL: OnceLock<Mutex<ClientPoolCache>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(ClientPoolCache::new()))
}

/// Clear all pooled `wreq::Client` instances, custom CA caches, and TLS session tickets
/// (e.g. after external IP reconnect rotation).
pub fn clear_http_client_pool() {
    client_pool_cache().lock().clear();
    cert_store_cache().lock().clear();
    shared_tls_session_cache().clear();
}

/// Return a pooled `wreq::Client` matching `cfg` (reusing BoringSSL contexts, TLS session tickets,
/// and keep-alive pools across probes, resolvers, and single-stream calls), building and caching a
/// new one on cache miss.
pub fn get_or_build_http_client(cfg: &HttpClientConfig) -> NetResult<wreq::Client> {
    let norm_proxy = match cfg
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let Some(norm) = normalize_proxy_url(raw) else {
                return Err(NetError::ProxyTransport(
                    "Invalid proxy URL configured (refusing fail-open direct fallback)".into(),
                ));
            };
            Some(norm)
        }
        None => None,
    };
    let norm_local = if norm_proxy.is_some() {
        None
    } else {
        cfg.local_address
            .as_deref()
            .map(|s| s.trim().trim_matches(|c| c == '[' || c == ']').to_string())
            .filter(|s| !s.is_empty())
    };
    let env_proxy_fingerprint = if cfg.trust_env_proxy && norm_proxy.is_none() {
        collect_env_proxy_fingerprint()
    } else {
        String::new()
    };
    let (custom_cert_paths, ca_fingerprint) = collect_custom_env_cert_paths();
    let key = ClientPoolKey {
        proxy_url: norm_proxy,
        local_address: norm_local,
        chrome_tls: cfg.chrome_tls,
        identity_encoding: cfg.identity_encoding,
        force_http1: cfg.force_http1,
        trust_env_proxy: cfg.trust_env_proxy,
        env_proxy_fingerprint,
        pool_max_idle_per_host: cfg.pool_max_idle_per_host,
        accept_invalid_certs: false,
        ca_fingerprint: ca_fingerprint.clone(),
        tls_profile: tls_profile_tag(cfg.chrome_tls, cfg.user_agent.as_deref()),
        connect_timeout_ms: cfg.connect_timeout.as_millis(),
        read_timeout_ms: cfg.read_timeout.map(|d| d.as_millis()),
        timeout_ms: cfg.timeout.map(|d| d.as_millis()),
    };

    if let Some(cached) = client_pool_cache().lock().get(&key) {
        return Ok(cached);
    }

    let custom_store = load_or_cached_custom_env_cert_store(&custom_cert_paths, &ca_fingerprint);
    let client = build_http_client_with_cert_store(cfg, custom_store)?;
    let mut pool = client_pool_cache().lock();
    if let Some(existing) = pool.get(&key) {
        return Ok(existing);
    }
    pool.insert(key, client.clone());
    Ok(client)
}

// ── Transparent Content-Encoding Decompression Helpers ─────────────────────────────────────

const MAX_CONTENT_ENCODING_LAYERS: usize = 4;
/// Minimum decoded bytes before enforcing the decompression expansion-ratio guard
/// (avoids false positives on tiny legitimate highly-compressible responses).
const DEFAULT_DECOMPRESS_RATIO_FLOOR_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum decoded:compressed expansion ratio enforced once past the floor.
const DEFAULT_MAX_DECOMPRESS_RATIO: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentEncodingKind {
    Identity,
    Gzip,
    Deflate,
    Zstd,
    Brotli,
}

fn parse_single_encoding_token(token: &str) -> Option<ContentEncodingKind> {
    match token {
        "" | "identity" => Some(ContentEncodingKind::Identity),
        "gzip" | "x-gzip" => Some(ContentEncodingKind::Gzip),
        "deflate" => Some(ContentEncodingKind::Deflate),
        "zstd" | "zst" => Some(ContentEncodingKind::Zstd),
        "br" => Some(ContentEncodingKind::Brotli),
        _ => None,
    }
}

/// Parse ALL `Content-Encoding` header values in wire order (innermost -> outermost).
/// Rejects unrecognized encodings and excessive stacking (> 4 layers) so multi-layer
/// or unknown encodings never silently corrupt downloaded files.
pub(crate) fn parse_content_encoding_chain(
    headers: &HeaderMap,
) -> NetResult<Vec<ContentEncodingKind>> {
    let mut chain = Vec::new();
    for val in headers.get_all(http::header::CONTENT_ENCODING) {
        let raw = val
            .to_str()
            .map_err(|_| NetError::Other("Invalid non-UTF-8 Content-Encoding header".into()))?;
        for part in raw.split(',') {
            let tok = part.trim().to_ascii_lowercase();
            if tok.is_empty() || tok == "identity" {
                continue;
            }
            let Some(kind) = parse_single_encoding_token(&tok) else {
                return Err(NetError::Other(format!(
                    "Unsupported Content-Encoding token '{tok}'"
                )));
            };
            chain.push(kind);
            if chain.len() > MAX_CONTENT_ENCODING_LAYERS {
                return Err(NetError::Other(format!(
                    "Too many stacked Content-Encoding layers (max {MAX_CONTENT_ENCODING_LAYERS})"
                )));
            }
        }
    }
    Ok(chain)
}

/// Best-effort parser for diagnostic/HTML snippet decoding: parses known layers and
/// logs a warning on unknown tokens rather than failing snippet inspection.
pub(crate) fn parse_content_encoding_chain_lossy(headers: &HeaderMap) -> Vec<ContentEncodingKind> {
    let mut chain = Vec::new();
    for val in headers.get_all(http::header::CONTENT_ENCODING) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(',') {
            let tok = part.trim().to_ascii_lowercase();
            if tok.is_empty() || tok == "identity" {
                continue;
            }
            if let Some(kind) = parse_single_encoding_token(&tok) {
                if chain.len() < MAX_CONTENT_ENCODING_LAYERS {
                    chain.push(kind);
                }
            } else {
                tracing::warn!(
                    "Ignoring unrecognized Content-Encoding token '{tok}' during snippet decode"
                );
            }
        }
    }
    chain
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_content_encoding(headers: &HeaderMap) -> ContentEncodingKind {
    parse_content_encoding_chain_lossy(headers)
        .last()
        .copied()
        .unwrap_or(ContentEncodingKind::Identity)
}

/// Decompress up to `max_bytes` from a bounded prefix slice according to `enc`,
/// falling back cleanly to the raw slice if the payload is truncated or non-conforming.
pub(crate) fn decompress_bytes_bounded(
    raw: &[u8],
    enc: ContentEncodingKind,
    max_bytes: usize,
) -> Vec<u8> {
    if raw.is_empty() || matches!(enc, ContentEncodingKind::Identity) {
        return raw[..raw.len().min(max_bytes)].to_vec();
    }
    let mut out = Vec::with_capacity(max_bytes.min(8192));
    fn read_limited(mut r: impl Read, out: &mut Vec<u8>, max_bytes: usize) -> bool {
        let mut buf = [0u8; 4096];
        let mut produced = false;
        while out.len() < max_bytes {
            let cap = (max_bytes - out.len()).min(buf.len());
            match r.read(&mut buf[..cap]) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    produced = true;
                }
                Err(_) => break,
            }
        }
        produced
    }

    let ok = match enc {
        ContentEncodingKind::Gzip => {
            read_limited(flate2::read::MultiGzDecoder::new(raw), &mut out, max_bytes)
        }
        ContentEncodingKind::Deflate => {
            if read_limited(flate2::read::ZlibDecoder::new(raw), &mut out, max_bytes) {
                true
            } else {
                out.clear();
                read_limited(flate2::read::DeflateDecoder::new(raw), &mut out, max_bytes)
            }
        }
        ContentEncodingKind::Zstd => match zstd::stream::read::Decoder::new(raw) {
            Ok(dec) => read_limited(dec, &mut out, max_bytes),
            Err(_) => false,
        },
        ContentEncodingKind::Brotli => {
            read_limited(brotli::Decompressor::new(raw, 4096), &mut out, max_bytes)
        }
        ContentEncodingKind::Identity => false,
    };

    if ok && !out.is_empty() {
        out
    } else {
        raw[..raw.len().min(max_bytes)].to_vec()
    }
}

/// Decompress a multi-layer `Content-Encoding` chain right-to-left (outermost first)
/// up to `max_bytes`.
pub(crate) fn decompress_bytes_bounded_chain(
    raw: &[u8],
    chain: &[ContentEncodingKind],
    max_bytes: usize,
) -> Vec<u8> {
    if raw.is_empty() || chain.is_empty() {
        return raw[..raw.len().min(max_bytes)].to_vec();
    }
    let mut cur = raw.to_vec();
    // Apply decoders right-to-left (RFC 9110 §8.4: encodings are listed in application order).
    let intermediate_cap = max_bytes
        .saturating_mul(4)
        .clamp(max_bytes, 4 * 1024 * 1024);
    for (idx, &enc) in chain.iter().rev().enumerate() {
        let cap = if idx + 1 == chain.len() {
            max_bytes
        } else {
            intermediate_cap
        };
        cur = decompress_bytes_bounded(&cur, enc, cap);
    }
    cur.truncate(max_bytes);
    cur
}

const MAX_DEFLATE_PROBE_BUF: usize = 64 * 1024;
const MAX_DECOMPRESS_SINGLE_PUSH_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
struct DecompressBombError(String);

impl fmt::Display for DecompressBombError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DecompressBombError {}

/// Bounded `std::io::Write` sink placed inside every streaming HTTP decoder layer so
/// decompression bombs abort immediately mid-write before unbounded memory allocation.
struct BoundedDecompressSink {
    buf: Vec<u8>,
    total_out: u64,
    call_out: u64,
    max_total_out: u64,
    max_call_out: u64,
    bomb_triggered: Option<String>,
}

impl BoundedDecompressSink {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            total_out: 0,
            call_out: 0,
            max_total_out: u64::MAX,
            max_call_out: MAX_DECOMPRESS_SINGLE_PUSH_BYTES,
            bomb_triggered: None,
        }
    }

    fn prepare_call(&mut self, max_total_out: u64, max_call_out: u64) {
        self.max_total_out = max_total_out;
        self.max_call_out = max_call_out;
        self.call_out = 0;
        self.bomb_triggered = None;
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    fn clear_buf(&mut self) {
        self.buf.clear();
    }

    fn take_bomb_error(&mut self) -> Option<String> {
        self.bomb_triggered.take()
    }
}

impl std::io::Write for BoundedDecompressSink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let next_total = self.total_out.saturating_add(data.len() as u64);
        let next_call = self.call_out.saturating_add(data.len() as u64);
        if next_total > self.max_total_out {
            let msg = format!(
                "Aborted HTTP decompression bomb ({next_total} bytes decoded exceeds safe limit {} bytes)",
                self.max_total_out
            );
            self.bomb_triggered = Some(msg.clone());
            return Err(std::io::Error::other(DecompressBombError(msg)));
        }
        if next_call > self.max_call_out {
            let msg = format!(
                "Aborted HTTP decompression bomb (single chunk expanded to {next_call} bytes, exceeding {} byte per-push cap)",
                self.max_call_out
            );
            self.bomb_triggered = Some(msg.clone());
            return Err(std::io::Error::other(DecompressBombError(msg)));
        }
        self.buf.extend_from_slice(data);
        self.total_out = next_total;
        self.call_out = next_call;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn map_codec_io_err(err: std::io::Error, sink: &mut BoundedDecompressSink, ctx: &str) -> NetError {
    if let Some(msg) = sink.take_bomb_error() {
        sink.clear_buf();
        return NetError::DecompressionBomb(msg);
    }
    if let Some(inner) = err.get_ref() {
        if let Some(bomb) = inner.downcast_ref::<DecompressBombError>() {
            sink.clear_buf();
            return NetError::DecompressionBomb(bomb.0.clone());
        }
        let mut src = inner.source();
        while let Some(s) = src {
            if let Some(bomb) = s.downcast_ref::<DecompressBombError>() {
                sink.clear_buf();
                return NetError::DecompressionBomb(bomb.0.clone());
            }
            src = s.source();
        }
    }
    sink.clear_buf();
    NetError::Other(format!("{ctx}: {err}"))
}

/// RFC 1950 §2.2 zlib header plausibility check on the first 2 bytes (`CMF`, `FLG`).
/// Raw deflate streams fail this check ~99.8% of the time on byte 2, enabling immediate
/// fallback to `DeflateRaw` without buffering large payloads.
fn looks_like_zlib_header(prefix: &[u8]) -> bool {
    if prefix.len() < 2 {
        return true;
    }
    let cmf = prefix[0];
    let flg = prefix[1];
    let cm = cmf & 0x0f;
    let cinfo = cmf >> 4;
    cm == 8 && cinfo <= 7 && (((cmf as u16) << 8) | (flg as u16)).is_multiple_of(31)
}

enum StreamDecoderInner {
    Gzip(Box<flate2::write::MultiGzDecoder<BoundedDecompressSink>>),
    DeflateZlib {
        dec: Box<flate2::write::ZlibDecoder<BoundedDecompressSink>>,
        initial_buf: Vec<u8>,
        seen_output: bool,
        probe_overflowed: bool,
    },
    DeflateRaw(Box<flate2::write::DeflateDecoder<BoundedDecompressSink>>),
    Zstd(Box<zstd::stream::write::Decoder<'static, BoundedDecompressSink>>),
    Brotli(Box<brotli::DecompressorWriter<BoundedDecompressSink>>),
}

impl StreamDecoderInner {
    fn from_kind(kind: ContentEncodingKind) -> NetResult<Option<Self>> {
        match kind {
            ContentEncodingKind::Identity => Ok(None),
            ContentEncodingKind::Gzip => Ok(Some(Self::Gzip(Box::new(
                flate2::write::MultiGzDecoder::new(BoundedDecompressSink::new()),
            )))),
            ContentEncodingKind::Deflate => Ok(Some(Self::DeflateZlib {
                dec: Box::new(flate2::write::ZlibDecoder::new(BoundedDecompressSink::new())),
                initial_buf: Vec::new(),
                seen_output: false,
                probe_overflowed: false,
            })),
            ContentEncodingKind::Zstd => {
                let dec = zstd::stream::write::Decoder::new(BoundedDecompressSink::new())
                    .map_err(|e| NetError::Other(format!("Failed to init zstd decoder: {e}")))?;
                Ok(Some(Self::Zstd(Box::new(dec))))
            }
            ContentEncodingKind::Brotli => Ok(Some(Self::Brotli(Box::new(
                brotli::DecompressorWriter::new(BoundedDecompressSink::new(), 4096),
            )))),
        }
    }

    fn prepare_call(&mut self, max_total_out: u64, max_call_out: u64) {
        match self {
            Self::Gzip(dec) => dec.get_mut().prepare_call(max_total_out, max_call_out),
            Self::DeflateZlib { dec, .. } => {
                dec.get_mut().prepare_call(max_total_out, max_call_out);
            }
            Self::DeflateRaw(dec) => dec.get_mut().prepare_call(max_total_out, max_call_out),
            Self::Zstd(dec) => dec.get_mut().prepare_call(max_total_out, max_call_out),
            Self::Brotli(dec) => dec.get_mut().prepare_call(max_total_out, max_call_out),
        }
    }

    fn push(
        &mut self,
        input: &[u8],
        out: &mut Vec<u8>,
        max_total_out: u64,
        max_call_out: u64,
    ) -> NetResult<()> {
        if input.is_empty() {
            return Ok(());
        }
        self.prepare_call(max_total_out, max_call_out);
        match self {
            Self::Gzip(dec) => {
                if let Err(e) = dec.write_all(input) {
                    return Err(map_codec_io_err(
                        e,
                        dec.get_mut(),
                        "Gzip stream decode error",
                    ));
                }
                out.extend_from_slice(dec.get_ref().as_slice());
                dec.get_mut().clear_buf();
                Ok(())
            }
            Self::DeflateZlib {
                dec,
                initial_buf,
                seen_output,
                probe_overflowed,
            } => {
                // Before feeding ZlibDecoder on an unverified prefix, check the 2-byte RFC 1950
                // header so raw-deflate streams of ANY chunk layout switch immediately without
                // requiring unbounded buffering.
                if !*seen_output && !*probe_overflowed {
                    let mut hdr = [0u8; 2];
                    let mut hlen = 0usize;
                    for &b in initial_buf.iter().take(2) {
                        hdr[hlen] = b;
                        hlen += 1;
                    }
                    for &b in input.iter().take(2 - hlen) {
                        hdr[hlen] = b;
                        hlen += 1;
                    }
                    if hlen == 2 && !looks_like_zlib_header(&hdr) {
                        let mut raw_sink = BoundedDecompressSink::new();
                        raw_sink.prepare_call(max_total_out, max_call_out);
                        let mut raw = Box::new(flate2::write::DeflateDecoder::new(raw_sink));
                        if !initial_buf.is_empty()
                            && let Err(re) = raw.write_all(initial_buf)
                        {
                            return Err(map_codec_io_err(
                                re,
                                raw.get_mut(),
                                "Deflate stream decode error",
                            ));
                        }
                        if let Err(re) = raw.write_all(input) {
                            return Err(map_codec_io_err(
                                re,
                                raw.get_mut(),
                                "Deflate stream decode error",
                            ));
                        }
                        out.extend_from_slice(raw.get_ref().as_slice());
                        raw.get_mut().clear_buf();
                        *self = Self::DeflateRaw(raw);
                        return Ok(());
                    }
                }

                // Keep `initial_buf` intact across `dec.write_all(input)` so even a chunk that
                // crosses `MAX_DEFLATE_PROBE_BUF` can still replay `initial_buf + input` into
                // `DeflateRaw` if `ZlibDecoder` rejects it immediately.
                let can_fallback_now = !*seen_output && !*probe_overflowed;
                match dec.write_all(input) {
                    Ok(()) => {
                        if !dec.get_ref().as_slice().is_empty() {
                            *seen_output = true;
                            initial_buf.clear();
                            initial_buf.shrink_to_fit();
                            out.extend_from_slice(dec.get_ref().as_slice());
                            dec.get_mut().clear_buf();
                        } else if !*probe_overflowed {
                            if initial_buf.len().saturating_add(input.len())
                                <= MAX_DEFLATE_PROBE_BUF
                            {
                                initial_buf.extend_from_slice(input);
                            } else {
                                // Enforce bounded probe memory while preventing partial-stream
                                // fallback on subsequent chunks.
                                initial_buf.clear();
                                initial_buf.shrink_to_fit();
                                *probe_overflowed = true;
                            }
                        }
                        Ok(())
                    }
                    Err(e) => {
                        if let Some(bomb_msg) = dec.get_mut().take_bomb_error() {
                            dec.get_mut().clear_buf();
                            return Err(NetError::DecompressionBomb(bomb_msg));
                        }
                        if can_fallback_now {
                            let mut raw_sink = BoundedDecompressSink::new();
                            raw_sink.prepare_call(max_total_out, max_call_out);
                            let mut raw = Box::new(flate2::write::DeflateDecoder::new(raw_sink));
                            if !initial_buf.is_empty()
                                && let Err(re) = raw.write_all(initial_buf)
                            {
                                return Err(map_codec_io_err(
                                    re,
                                    raw.get_mut(),
                                    "Deflate stream decode error",
                                ));
                            }
                            if let Err(re) = raw.write_all(input) {
                                return Err(map_codec_io_err(
                                    re,
                                    raw.get_mut(),
                                    "Deflate stream decode error",
                                ));
                            }
                            out.extend_from_slice(raw.get_ref().as_slice());
                            raw.get_mut().clear_buf();
                            *self = Self::DeflateRaw(raw);
                            Ok(())
                        } else {
                            Err(map_codec_io_err(
                                e,
                                dec.get_mut(),
                                "Deflate stream decode error",
                            ))
                        }
                    }
                }
            }
            Self::DeflateRaw(dec) => {
                if let Err(e) = dec.write_all(input) {
                    return Err(map_codec_io_err(
                        e,
                        dec.get_mut(),
                        "Deflate stream decode error",
                    ));
                }
                out.extend_from_slice(dec.get_ref().as_slice());
                dec.get_mut().clear_buf();
                Ok(())
            }
            Self::Zstd(dec) => {
                if let Err(e) = dec.write_all(input) {
                    return Err(map_codec_io_err(
                        e,
                        dec.get_mut(),
                        "Zstd stream decode error",
                    ));
                }
                out.extend_from_slice(dec.get_ref().as_slice());
                dec.get_mut().clear_buf();
                Ok(())
            }
            Self::Brotli(dec) => {
                if let Err(e) = dec.write_all(input) {
                    return Err(map_codec_io_err(
                        e,
                        dec.get_mut(),
                        "Brotli stream decode error",
                    ));
                }
                out.extend_from_slice(dec.get_ref().as_slice());
                dec.get_mut().clear_buf();
                Ok(())
            }
        }
    }

    fn finish(
        &mut self,
        out: &mut Vec<u8>,
        max_total_out: u64,
        max_call_out: u64,
    ) -> NetResult<()> {
        self.prepare_call(max_total_out, max_call_out);
        match self {
            Self::Gzip(dec) => {
                if let Err(e) = dec.try_finish() {
                    return Err(map_codec_io_err(
                        e,
                        dec.get_mut(),
                        "Gzip stream finish error",
                    ));
                }
                out.extend_from_slice(dec.get_ref().as_slice());
                dec.get_mut().clear_buf();
                Ok(())
            }
            Self::DeflateZlib {
                dec,
                initial_buf,
                seen_output,
                probe_overflowed,
                ..
            } => match dec.try_finish() {
                Ok(()) => {
                    out.extend_from_slice(dec.get_ref().as_slice());
                    dec.get_mut().clear_buf();
                    initial_buf.clear();
                    Ok(())
                }
                Err(e) => {
                    if let Some(bomb_msg) = dec.get_mut().take_bomb_error() {
                        dec.get_mut().clear_buf();
                        return Err(NetError::DecompressionBomb(bomb_msg));
                    }
                    if !*seen_output && !*probe_overflowed && !initial_buf.is_empty() {
                        let mut raw_sink = BoundedDecompressSink::new();
                        raw_sink.prepare_call(max_total_out, max_call_out);
                        let mut raw = Box::new(flate2::write::DeflateDecoder::new(raw_sink));
                        if let Err(re) = raw.write_all(initial_buf) {
                            return Err(map_codec_io_err(
                                re,
                                raw.get_mut(),
                                "Deflate stream finish error",
                            ));
                        }
                        if let Err(re) = raw.try_finish() {
                            return Err(map_codec_io_err(
                                re,
                                raw.get_mut(),
                                "Deflate stream finish error",
                            ));
                        }
                        out.extend_from_slice(raw.get_ref().as_slice());
                        raw.get_mut().clear_buf();
                        *self = Self::DeflateRaw(raw);
                        Ok(())
                    } else {
                        Err(map_codec_io_err(
                            e,
                            dec.get_mut(),
                            "Deflate stream finish error",
                        ))
                    }
                }
            },
            Self::DeflateRaw(dec) => {
                if let Err(e) = dec.try_finish() {
                    return Err(map_codec_io_err(
                        e,
                        dec.get_mut(),
                        "Deflate stream finish error",
                    ));
                }
                out.extend_from_slice(dec.get_ref().as_slice());
                dec.get_mut().clear_buf();
                Ok(())
            }
            Self::Zstd(dec) => {
                if let Err(e) = dec.do_finish() {
                    return Err(map_codec_io_err(
                        e,
                        dec.get_mut(),
                        "Zstd stream finish error",
                    ));
                }
                out.extend_from_slice(dec.get_ref().as_slice());
                dec.get_mut().clear_buf();
                Ok(())
            }
            Self::Brotli(dec) => {
                if let Err(e) = dec.close() {
                    return Err(map_codec_io_err(
                        e,
                        dec.get_mut(),
                        "Brotli stream finish error",
                    ));
                }
                out.extend_from_slice(dec.get_ref().as_slice());
                dec.get_mut().clear_buf();
                Ok(())
            }
        }
    }
}

/// Streaming decompressor for residual single- or multi-layer `Content-Encoding` responses
/// (`gzip`, `x-gzip`, `deflate` zlib/raw, `zstd`, `br`) applied right-to-left (outermost first),
/// with built-in decompression-bomb expansion ratio protection enforced mid-write inside every
/// codec layer.
pub(crate) struct StreamDecompressor {
    /// Decoders stored in decode order (outermost wire encoding first -> innermost last).
    layers: Vec<StreamDecoderInner>,
    compressed_in: u64,
    decompressed_out: u64,
    ratio_floor_bytes: u64,
    max_ratio: u64,
}

impl StreamDecompressor {
    #[cfg(test)]
    pub(crate) fn new(kind: ContentEncodingKind) -> NetResult<Self> {
        Self::from_chain(&[kind])
    }

    pub(crate) fn from_headers(headers: &HeaderMap) -> NetResult<Self> {
        let chain = parse_content_encoding_chain(headers)?;
        Self::from_chain(&chain)
    }

    pub(crate) fn from_chain(chain: &[ContentEncodingKind]) -> NetResult<Self> {
        let mut layers = Vec::with_capacity(chain.len());
        for &kind in chain.iter().rev() {
            if let Some(dec) = StreamDecoderInner::from_kind(kind)? {
                layers.push(dec);
            }
        }
        Ok(Self {
            layers,
            compressed_in: 0,
            decompressed_out: 0,
            ratio_floor_bytes: DEFAULT_DECOMPRESS_RATIO_FLOOR_BYTES,
            max_ratio: DEFAULT_MAX_DECOMPRESS_RATIO,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_bomb_limits(mut self, floor_bytes: u64, max_ratio: u64) -> Self {
        self.ratio_floor_bytes = floor_bytes;
        self.max_ratio = max_ratio;
        self
    }

    pub(crate) fn is_active(&self) -> bool {
        !self.layers.is_empty()
    }

    /// Maximum cumulative bytes any decoder layer may emit given current wire bytes received.
    /// Matches `decoded >= ratio_floor_bytes && decoded > compressed_in.max(1) * max_ratio`.
    fn current_max_total_out(&self) -> u64 {
        let wire = self.compressed_in.max(1);
        let ratio_cap = wire.saturating_mul(self.max_ratio);
        self.ratio_floor_bytes.saturating_sub(1).max(ratio_cap)
    }

    fn check_expansion_ratio(&self) -> NetResult<()> {
        if !self.is_active() || self.decompressed_out < self.ratio_floor_bytes {
            return Ok(());
        }
        let wire = self.compressed_in.max(1);
        let limit = wire.saturating_mul(self.max_ratio);
        if self.decompressed_out > limit {
            return Err(NetError::DecompressionBomb(format!(
                "Aborted HTTP decompression bomb ({} bytes decoded from {} compressed bytes, limit {}x)",
                self.decompressed_out, self.compressed_in, self.max_ratio
            )));
        }
        Ok(())
    }

    pub(crate) fn push(&mut self, input: &[u8], out: &mut Vec<u8>) -> NetResult<()> {
        if input.is_empty() {
            return Ok(());
        }
        if self.layers.is_empty() {
            out.extend_from_slice(input);
            return Ok(());
        }
        self.compressed_in = self.compressed_in.saturating_add(input.len() as u64);
        let max_total = self.current_max_total_out();
        let max_call = MAX_DECOMPRESS_SINGLE_PUSH_BYTES;
        if self.layers.len() == 1 {
            let before = out.len();
            self.layers[0].push(input, out, max_total, max_call)?;
            self.decompressed_out = self
                .decompressed_out
                .saturating_add((out.len() - before) as u64);
            return self.check_expansion_ratio();
        }

        let mut stage_in = Vec::new();
        let mut stage_out = Vec::new();
        self.layers[0].push(input, &mut stage_in, max_total, max_call)?;
        for layer in &mut self.layers[1..] {
            if stage_in.is_empty() {
                break;
            }
            stage_out.clear();
            layer.push(&stage_in, &mut stage_out, max_total, max_call)?;
            std::mem::swap(&mut stage_in, &mut stage_out);
            if (stage_in.len() as u64) >= self.ratio_floor_bytes {
                let wire = self.compressed_in.max(1);
                if (stage_in.len() as u64) > wire.saturating_mul(self.max_ratio) {
                    return Err(NetError::DecompressionBomb(format!(
                        "Aborted nested HTTP decompression bomb (limit {}x)",
                        self.max_ratio
                    )));
                }
            }
        }
        self.decompressed_out = self.decompressed_out.saturating_add(stage_in.len() as u64);
        self.check_expansion_ratio()?;
        out.extend_from_slice(&stage_in);
        Ok(())
    }

    pub(crate) fn finish(&mut self, out: &mut Vec<u8>) -> NetResult<()> {
        if self.layers.is_empty() {
            return Ok(());
        }
        let max_total = self.current_max_total_out();
        let max_call = MAX_DECOMPRESS_SINGLE_PUSH_BYTES;
        if self.layers.len() == 1 {
            let before = out.len();
            self.layers[0].finish(out, max_total, max_call)?;
            self.decompressed_out = self
                .decompressed_out
                .saturating_add((out.len() - before) as u64);
            return self.check_expansion_ratio();
        }

        let mut pending = Vec::new();
        let mut next_buf = Vec::new();
        let total_layers = self.layers.len();
        for idx in 0..total_layers {
            next_buf.clear();
            if !pending.is_empty() {
                self.layers[idx].push(&pending, &mut next_buf, max_total, max_call)?;
            }
            self.layers[idx].finish(&mut next_buf, max_total, max_call)?;
            std::mem::swap(&mut pending, &mut next_buf);
            if (pending.len() as u64) >= self.ratio_floor_bytes {
                let wire = self.compressed_in.max(1);
                if (pending.len() as u64) > wire.saturating_mul(self.max_ratio) {
                    return Err(NetError::DecompressionBomb(format!(
                        "Aborted nested HTTP decompression bomb on finish (limit {}x)",
                        self.max_ratio
                    )));
                }
            }
        }
        self.decompressed_out = self.decompressed_out.saturating_add(pending.len() as u64);
        self.check_expansion_ratio()?;
        out.extend_from_slice(&pending);
        Ok(())
    }
}

// ── RFC 6265 Cookie Jar ────────────────────────────────────────────────────────────────────

const MAX_MANAGED_COOKIES: usize = 256;

#[derive(Clone)]
struct StoredCookie {
    name: String,
    value: String,
    /// Leading dot indicates subdomain matching (`.example.com`); no dot = host-only.
    domain: String,
    path: String,
    secure: bool,
    /// True if this cookie was received over HTTPS (never downgraded to plaintext HTTP).
    from_https: bool,
    /// Optional absolute expiry timestamp (`Max-Age` or `Expires`).
    expires: Option<std::time::SystemTime>,
}

impl fmt::Debug for StoredCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCookie")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .field("from_https", &self.from_https)
            .field("expires", &self.expires)
            .finish()
    }
}

fn parse_cookie_expires(raw: &str) -> Option<std::time::SystemTime> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(t) = httpdate::parse_http_date(trimmed) {
        return Some(t);
    }
    // Many servers emit Netscape-style `Thu, 01-Jan-1970 00:00:00 GMT` with hyphens around month
    // and 4-digit year; normalize date hyphens to spaces and retry `httpdate`.
    if let Some((prefix, rest)) = trimmed.split_once(',') {
        let rest_trim = rest.trim();
        let mut parts = rest_trim.splitn(2, ' ');
        if let (Some(date_part), Some(time_part)) = (parts.next(), parts.next())
            && date_part.contains('-')
        {
            let norm = format!("{prefix}, {} {time_part}", date_part.replace('-', " "));
            if let Ok(t) = httpdate::parse_http_date(&norm) {
                return Some(t);
            }
        }
    }
    None
}

/// Manual RFC 6265 cookie jar used across manual redirect hops so `Set-Cookie` headers
/// propagate cleanly on same-site hops without leaking cross-site or over HTTPS->HTTP downgrades.
#[derive(Clone, Default)]
pub struct ManagedCookieJar {
    cookies: Vec<StoredCookie>,
}

impl fmt::Debug for ManagedCookieJar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedCookieJar")
            .field("count", &self.cookies.len())
            .field("cookies", &self.cookies)
            .finish()
    }
}

impl ManagedCookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed cookies from an explicit `Cookie: a=1; b=2` header scoped safely to `origin_url`.
    pub fn absorb_cookie_header(&mut self, raw_cookie: &str, origin_url: &str) {
        let Ok(parsed) = Url::parse(origin_url) else {
            return;
        };
        let Some(host) = parsed.host_str() else {
            return;
        };
        let is_https = parsed.scheme().eq_ignore_ascii_case("https");
        let norm_host = normalize_host_dots(host);
        let reg = registrable_domain(host);
        let is_ip = norm_host.parse::<IpAddr>().is_ok()
            || parse_legacy_ipv4(&norm_host).is_some()
            || reg.parse::<IpAddr>().is_ok()
            || parse_legacy_ipv4(&reg).is_some();
        let scope_domain = if is_ip || is_public_suffix(&reg) {
            norm_host
        } else {
            format!(".{reg}")
        };
        for pair in raw_cookie.split(';') {
            let piece = pair.trim();
            let Some((k, v)) = piece.split_once('=') else {
                continue;
            };
            let name = k.trim();
            let val = v.trim();
            if name.is_empty() {
                continue;
            }
            self.upsert(StoredCookie {
                name: name.to_string(),
                value: val.to_string(),
                domain: scope_domain.clone(),
                path: "/".to_string(),
                secure: is_https,
                from_https: is_https,
                expires: None,
            });
        }
    }

    /// Parse a single `Set-Cookie` response header and store it if domain/security rules allow.
    pub fn absorb_set_cookie(&mut self, header_val: &str, response_url: &str) {
        let Ok(parsed) = Url::parse(response_url) else {
            return;
        };
        let Some(req_host) = parsed.host_str() else {
            return;
        };
        let is_https = parsed.scheme().eq_ignore_ascii_case("https");
        let mut parts = header_val.split(';');
        let Some(first) = parts.next() else {
            return;
        };
        let Some((k, v)) = first.split_once('=') else {
            return;
        };
        let name = k.trim().to_string();
        let value = v.trim().to_string();
        if name.is_empty() {
            return;
        }

        let mut domain = normalize_host_dots(req_host);
        let mut path = default_cookie_path(parsed.path());
        let mut secure = false;
        let mut has_max_age = false;
        let mut max_age_expired = false;
        let mut max_age_expires: Option<std::time::SystemTime> = None;
        let mut header_expires: Option<std::time::SystemTime> = None;

        for attr in parts {
            let a = attr.trim();
            if a.is_empty() {
                continue;
            }
            if let Some((ak, av)) = a.split_once('=') {
                let akl = ak.trim().to_ascii_lowercase();
                let avt = av.trim();
                match akl.as_str() {
                    "domain" => {
                        let clean = normalize_host_dots(avt.trim_start_matches('.'));
                        if !clean.is_empty() {
                            let dot_dom = format!(".{clean}");
                            if cookie_domain_matches(&dot_dom, req_host) {
                                domain = dot_dom;
                            } else {
                                // Reject cross-site or public-suffix Set-Cookie Domain!
                                return;
                            }
                        }
                    }
                    "path" => {
                        if avt.starts_with('/') {
                            path = avt.to_string();
                        }
                    }
                    "max-age" => {
                        if let Ok(n) = avt.parse::<i64>() {
                            has_max_age = true;
                            if n <= 0 {
                                max_age_expired = true;
                                max_age_expires = None;
                            } else {
                                max_age_expired = false;
                                max_age_expires = std::time::SystemTime::now()
                                    .checked_add(Duration::from_secs(n as u64));
                            }
                        }
                    }
                    "expires" => {
                        if let Some(ts) = parse_cookie_expires(avt) {
                            header_expires = Some(ts);
                        }
                    }
                    _ => {}
                }
            } else if a.eq_ignore_ascii_case("secure") {
                secure = true;
            }
        }

        let now = std::time::SystemTime::now();
        // RFC 6265 §5.3: Max-Age takes precedence over Expires.
        let (expired, expires) = if has_max_age {
            (max_age_expired, max_age_expires)
        } else if let Some(exp) = header_expires {
            (exp <= now, Some(exp))
        } else {
            (false, None)
        };

        if expired {
            self.cookies
                .retain(|c| !(c.name == name && c.domain == domain && c.path == path));
            return;
        }

        self.upsert(StoredCookie {
            name,
            value,
            domain,
            path,
            secure,
            from_https: is_https,
            expires,
        });
    }

    fn upsert(&mut self, ck: StoredCookie) {
        if let Some(existing) = self
            .cookies
            .iter_mut()
            .find(|c| c.name == ck.name && c.domain == ck.domain && c.path == ck.path)
        {
            existing.value = ck.value;
            existing.secure = ck.secure;
            existing.from_https = ck.from_https;
            existing.expires = ck.expires;
            return;
        }
        if self.cookies.len() >= MAX_MANAGED_COOKIES {
            let now = std::time::SystemTime::now();
            self.cookies
                .retain(|c| c.expires.is_none_or(|exp| exp > now));
            while self.cookies.len() >= MAX_MANAGED_COOKIES {
                self.cookies.remove(0);
            }
        }
        self.cookies.push(ck);
    }

    /// Format a `Cookie` header value containing all matching cookies for `target_url`.
    pub fn cookie_header_for_url(&self, target_url: &str) -> String {
        let Ok(parsed) = Url::parse(target_url) else {
            return String::new();
        };
        let Some(host) = parsed.host_str() else {
            return String::new();
        };
        let path = parsed.path();
        let is_https = parsed.scheme().eq_ignore_ascii_case("https");
        let now = std::time::SystemTime::now();
        let mut matched: Vec<(usize, usize, usize, &str, &str, &str, &str)> = Vec::new();
        for (idx, ck) in self.cookies.iter().enumerate() {
            if ck.expires.is_some_and(|exp| exp <= now) {
                continue;
            }
            if (ck.secure || ck.from_https) && !is_https {
                continue;
            }
            if !cookie_domain_matches(&ck.domain, host) {
                continue;
            }
            if !cookie_path_matches(&ck.path, path) {
                continue;
            }
            let dom_norm = ck.domain.trim_start_matches('.');
            matched.push((
                ck.path.len(),
                dom_norm.len(),
                idx,
                dom_norm,
                ck.path.as_str(),
                ck.name.as_str(),
                ck.value.as_str(),
            ));
        }
        // RFC 6265 §5.4: longest path first, then longest domain, preserving insertion order on ties
        matched.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        let mut seen: HashSet<(&str, String, &str)> = HashSet::new();
        let mut pairs: Vec<String> = Vec::with_capacity(matched.len());
        for (_, _, _, dom_norm, ck_path, name, val) in matched {
            if seen.insert((name, dom_norm.to_ascii_lowercase(), ck_path)) {
                pairs.push(format!("{name}={val}"));
            }
        }
        pairs.join("; ")
    }
}

/// RFC 6265 §5.1.4 default-path calculation from a request URI path.
fn default_cookie_path(req_path: &str) -> String {
    if !req_path.starts_with('/') {
        return "/".to_string();
    }
    match req_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => req_path[..idx].to_string(),
    }
}

// ── Header / Referer / Content-Disposition / Content-Range Helpers ─────────────────────────

/// Compute a polite origin `Referer` header without ever leaking embedded `user:pass@` credentials.
pub fn origin_referer(url: &str) -> String {
    let Ok(parsed) = Url::parse(url) else {
        return String::new();
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return String::new();
    }
    let Some(host) = parsed.host_str() else {
        return String::new();
    };
    match parsed.port() {
        Some(port) => format!("{}://{host}:{port}/", parsed.scheme()),
        None => format!("{}://{host}/", parsed.scheme()),
    }
}

pub(crate) fn normalized_origin_tuple(url: &str) -> Option<(String, String, u16)> {
    let parsed = Url::parse(url).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = normalize_host_dots(parsed.host_str()?);
    if host.is_empty() {
        return None;
    }
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    Some((scheme, host, port))
}

pub fn same_normalized_origin(a: &str, b: &str) -> bool {
    match (normalized_origin_tuple(a), normalized_origin_tuple(b)) {
        (Some(oa), Some(ob)) => oa == ob,
        _ => false,
    }
}

fn url_origin_tuple(url: &str) -> (String, String, u16) {
    normalized_origin_tuple(url).unwrap_or_else(|| (String::new(), String::new(), 0))
}

/// Compute Chromium-coherent `Sec-Fetch-Site` (`"same-origin"`, `"same-site"`, `"cross-site"`, or `"none"`).
pub fn compute_sec_fetch_site(target_url: &str, referer: &str) -> &'static str {
    let ref_clean = referer.trim();
    if ref_clean.is_empty() {
        return "none";
    }
    let t = url_origin_tuple(target_url);
    let r = url_origin_tuple(ref_clean);
    if t.1.is_empty() || r.1.is_empty() {
        return "none";
    }
    if t == r {
        return "same-origin";
    }
    let td = registrable_domain(&t.1);
    let rd = registrable_domain(&r.1);
    if !td.is_empty() && td == rd && (t.0 == r.0 || t.0 == "https") {
        return "same-site";
    }
    "cross-site"
}

fn strip_unicode_bidi_controls(input: &str) -> String {
    input
        .chars()
        .filter(|&ch| {
            !matches!(
                ch,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{061C}'
            )
        })
        .collect()
}

fn clean_content_disposition_candidate(raw: &str) -> Option<String> {
    let stripped = strip_unicode_bidi_controls(raw);
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned = sanitize_filename(trimmed);
    if cleaned.is_empty() {
        return None;
    }
    // Reject `sanitize_filename`'s `"download"` fallback unless the raw input was literally `"download"`.
    if cleaned == "download" && !trimmed.eq_ignore_ascii_case("download") {
        return None;
    }
    Some(cleaned)
}

/// Parse RFC 5987 `filename*=charset'lang'value`, quoted `filename="..."`, or unquoted `filename=...`.
pub fn parse_content_disposition(header_val: &str) -> Option<String> {
    static RFC5987_RE: OnceLock<Regex> = OnceLock::new();
    static QUOTED_RE: OnceLock<Regex> = OnceLock::new();
    static UNQUOTED_RE: OnceLock<Regex> = OnceLock::new();

    if header_val.trim().is_empty() {
        return None;
    }

    let rfc5987 = RFC5987_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[;\s])filename\*\s*=\s*([^']*)'[^']*'([^;]+)").unwrap()
    });
    if let Some(caps) = rfc5987.captures(header_val) {
        let charset = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("utf-8");
        let raw_val = caps
            .get(2)
            .map(|m| m.as_str().trim().trim_matches('"'))
            .unwrap_or("");
        let decoded_bytes: Vec<u8> = percent_decode_str(raw_val).collect();
        let decoded = if let Some(enc) = encoding_rs::Encoding::for_label(charset.as_bytes()) {
            enc.decode(&decoded_bytes).0.into_owned()
        } else {
            String::from_utf8_lossy(&decoded_bytes).into_owned()
        };
        if let Some(cleaned) = clean_content_disposition_candidate(&decoded) {
            return Some(cleaned);
        }
    }

    let quoted = QUOTED_RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|[;\s])filename\s*=\s*"((?:\\.|[^"\\])*)""#).unwrap()
    });
    if let Some(caps) = quoted.captures(header_val) {
        let inner = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let mut unescaped = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    unescaped.push(next);
                }
            } else {
                unescaped.push(c);
            }
        }
        if let Some(cleaned) = clean_content_disposition_candidate(&unescaped) {
            return Some(cleaned);
        }
    }

    let unquoted =
        UNQUOTED_RE.get_or_init(|| Regex::new(r"(?i)(?:^|[;\s])filename\s*=\s*([^;]+)").unwrap());
    if let Some(caps) = unquoted.captures(header_val) {
        let raw_val = caps
            .get(1)
            .map(|m| m.as_str().trim().trim_matches('"').trim_matches('\''))
            .unwrap_or("");
        if let Some(cleaned) = clean_content_disposition_candidate(raw_val) {
            return Some(cleaned);
        }
    }
    None
}

/// Parse an HTTP `Content-Range` header (`bytes <start>-<end>/<total|*>`) into `(start, end, total)`.
pub fn parse_content_range(header_val: &str) -> Option<(u64, Option<u64>, Option<u64>)> {
    static CR_RE: OnceLock<Regex> = OnceLock::new();
    let re =
        CR_RE.get_or_init(|| Regex::new(r"(?i)^bytes\s+(\d+)-(\d+)?\s*/\s*(\d+|\*)$").unwrap());
    let caps = re.captures(header_val.trim())?;
    let start: u64 = caps.get(1)?.as_str().parse().ok()?;
    let end: Option<u64> = match caps.get(2) {
        Some(m) => Some(m.as_str().parse().ok()?),
        None => None,
    };
    let total: Option<u64> = match caps.get(3)? {
        m if m.as_str() == "*" => None,
        m => Some(m.as_str().parse().ok()?),
    };
    if let Some(e) = end
        && e < start
    {
        return None;
    }
    if let Some(t) = total
        && t <= end.unwrap_or(start)
    {
        return None;
    }
    Some((start, end, total))
}

/// Parse a `Content-Range: bytes */<total>` 416 unsatisfied range header into `total`.
pub fn parse_content_range_total(header_val: &str) -> Option<u64> {
    let (_, tail) = header_val.rsplit_once('/')?;
    tail.trim().parse::<u64>().ok()
}

/// Return a strong `ETag` (ignoring weak `W/...` tags per RFC 9110 `If-Range`).
pub fn parse_strong_etag(header_val: &str) -> Option<String> {
    let trimmed = header_val.trim();
    if trimmed.is_empty() || trimmed.starts_with("W/") || trimmed.starts_with("w/") {
        return None;
    }
    Some(trimmed.to_string())
}

/// Derive a safe fallback filename from a URL path and optional MIME type.
pub fn filename_from_url(raw_url: &str, content_type: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url) else {
        return "download".into();
    };
    let raw_path = percent_decode_str(parsed.path())
        .decode_utf8_lossy()
        .into_owned();
    let leaf = raw_path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
    let candidate = if leaf.is_empty()
        || leaf.eq_ignore_ascii_case("download")
        || leaf.eq_ignore_ascii_case("uc")
    {
        let host = parsed
            .host_str()
            .unwrap_or("download")
            .trim_matches(|c| c == '[' || c == ']')
            .replace(':', "-");
        let ext = guess_ext_from_mime(content_type);
        format!("{host}{ext}")
    } else if !leaf.contains('.') && !content_type.is_empty() {
        let ext = guess_ext_from_mime(content_type);
        format!("{leaf}{ext}")
    } else {
        leaf.to_string()
    };
    sanitize_filename(&candidate)
}

fn guess_ext_from_mime(content_type: &str) -> &'static str {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "application/zip" => ".zip",
        "application/x-7z-compressed" => ".7z",
        "application/vnd.rar" | "application/x-rar-compressed" => ".rar",
        "application/gzip" => ".gz",
        "application/x-tar" => ".tar",
        "application/pdf" => ".pdf",
        "video/mp4" => ".mp4",
        "video/webm" => ".webm",
        "video/x-matroska" => ".mkv",
        "audio/mpeg" => ".mp3",
        "audio/flac" => ".flac",
        "audio/ogg" => ".ogg",
        "image/png" => ".png",
        "image/jpeg" => ".jpg",
        "image/webp" => ".webp",
        "image/gif" => ".gif",
        "application/json" => ".json",
        "text/plain" => ".txt",
        _ => "",
    }
}

/// Detect Cloudflare Turnstile, human verification gates, or CAPTCHA challenges in HTML.
pub fn detect_captcha_or_challenge(html_text: &str, status_code: u16) -> Option<String> {
    let lower = html_text.to_ascii_lowercase();
    if matches!(status_code, 403 | 429 | 503)
        && (lower.contains("cf-turnstile")
            || lower.contains("challenge-platform")
            || lower.contains("just a moment...")
            || lower.contains("<title>just a moment"))
    {
        return Some(
            "Blocked by Cloudflare anti-bot challenge — open the link in your browser to download."
                .into(),
        );
    }
    const HUMAN_MARKERS: &[&str] = &[
        "are you a human",
        "human verification",
        "verify you are human",
        "bot verification",
        "please verify that you are human",
    ];
    if HUMAN_MARKERS.iter().any(|m| lower.contains(m)) {
        return Some(
            "Blocked by anti-bot verification ('Are you a human?') — open in your browser or refresh browser cookies after solving."
                .into(),
        );
    }
    if (lower.contains("cf-turnstile")
        || lower.contains("g-recaptcha")
        || lower.contains("h-captcha"))
        && !lower.contains("downloadbutton")
    {
        return Some("Requires CAPTCHA verification in a web browser.".into());
    }
    None
}

/// Map a `wreq::Error` into our typed `NetError`, redacting any proxy credentials.
pub fn map_wreq_error(err: wreq::Error, proxy_url: Option<&str>) -> NetError {
    let mut extra_secrets = Vec::new();
    if let Some(pu) = proxy_url
        && let Ok(parsed) = Url::parse(pu)
        && let Some(pw) = parsed.password()
    {
        extra_secrets.push(pw.to_string());
    }
    // Check nested source chain for SSRF DNS resolver rejections (fail immediately as HTTP 403)
    // and preserve SsrfSafeResolver DNS lookup error messages.
    {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&err);
        let mut dns_err_msg: Option<String> = None;
        while let Some(e) = cur {
            let s = e.to_string();
            if s.contains("SSRF blocked:") {
                return NetError::permanent_http(403, redact_proxy_secrets(&s, &extra_secrets));
            }
            if dns_err_msg.is_none()
                && (s.contains("DNS lookup failed for ")
                    || s.contains("DNS lookup returned no addresses for "))
            {
                dns_err_msg = Some(redact_proxy_secrets(&s, &extra_secrets));
            }
            cur = e.source();
        }
        if let Some(msg) = dns_err_msg
            && proxy_url.is_none()
        {
            return NetError::Other(msg);
        }
    }
    let msg = redact_proxy_secrets(&err.to_string(), &extra_secrets);
    let low = msg.to_ascii_lowercase();
    if err.is_proxy_connect()
        || err.is_proxy_auth()
        || (proxy_url.is_some()
            && (err.is_connect()
                || low.contains("proxy")
                || low.contains("socks")
                || low.contains("407")))
    {
        return NetError::ProxyTransport(msg);
    }
    NetError::Other(msg)
}

/// Build coherent request headers (normalizing `HeadlessChrome`, suppressing nav headers on
/// `HEAD`/`Range`, setting `Sec-Fetch-Site`, and enforcing `Accept-Encoding: identity` on streams).
pub fn prepare_request_headers(
    method: &Method,
    url: &str,
    extra_headers: &HashMap<String, String>,
    stream: bool,
    cookie_jar: &ManagedCookieJar,
) -> HeaderMap {
    let mut map: HashMap<String, (String, String)> = HashMap::new();
    map.insert(
        "user-agent".into(),
        ("User-Agent".into(), DEFAULT_USER_AGENT.into()),
    );
    if stream {
        map.insert(
            "accept-encoding".into(),
            ("Accept-Encoding".into(), "identity".into()),
        );
    }

    for (k, v) in extra_headers {
        let kl = k.trim().to_ascii_lowercase();
        if kl.is_empty() || kl == "cookie" {
            continue;
        }
        let mut clean_v = v.clone();
        if kl == "user-agent" && clean_v.contains("HeadlessChrome/") {
            clean_v = clean_v.replace("HeadlessChrome/", "Chrome/");
        } else if kl == "sec-ch-ua" && clean_v.contains("HeadlessChrome") {
            clean_v = clean_v.replace("HeadlessChrome", "Google Chrome");
        }
        map.insert(kl, (k.trim().to_string(), clean_v));
    }

    let is_head_or_range = *method == Method::HEAD || map.contains_key("range");
    if is_head_or_range {
        for nav_k in NAV_ONLY_HEADER_KEYS {
            map.remove(*nav_k);
        }
    }
    if stream {
        map.insert(
            "accept-encoding".into(),
            ("Accept-Encoding".into(), "identity".into()),
        );
    }

    // RFC 9110 §10.1.3: never send an https:// Referer on a plaintext http:// request.
    if Url::parse(url).is_ok_and(|u| u.scheme().eq_ignore_ascii_case("http"))
        && let Some((_, ref_val)) = map.get("referer")
        && ref_val
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("https://")
    {
        map.remove("referer");
    }

    if let Some((_, ref_val)) = map.get("referer").cloned()
        && !map.contains_key("sec-fetch-site")
    {
        let sfs = compute_sec_fetch_site(url, &ref_val);
        map.insert(
            "sec-fetch-site".into(),
            ("Sec-Fetch-Site".into(), sfs.into()),
        );
    }

    let cookie_val = cookie_jar.cookie_header_for_url(url);
    if !cookie_val.is_empty() {
        map.insert("cookie".into(), ("Cookie".into(), cookie_val));
    }

    let mut out = HeaderMap::new();
    for (_, (orig_k, val)) in map {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(orig_k.as_bytes()),
            HeaderValue::from_str(&val),
        ) {
            out.insert(hn, hv);
        }
    }
    out
}

/// Fast synchronous IP-literal SSRF check (hostname DNS lookups + SSRF validation run once
/// inside `SsrfSafeResolver` with single-flight 60s LRU caching, eliminating double `lookup_host`).
fn verify_literal_ip_not_internal(url: &Url) -> NetResult<()> {
    let Some(host) = url.host_str() else {
        return Err(NetError::permanent_http(400, "URL missing hostname"));
    };
    let clean_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = clean_host.parse::<IpAddr>()
        && is_internal_ip(ip)
    {
        return Err(NetError::permanent_http(
            403,
            format!("Blocked direct connection to internal IP {ip}"),
        ));
    }
    Ok(())
}

/// Response returned after manual SSRF-validated redirect resolution.
pub struct RedirectResponse {
    pub response: wreq::Response,
    pub final_url: String,
    pub resolved_cookie_header: String,
    pub resolved_cookie_jar: ManagedCookieJar,
    pub redirect_hops: usize,
}

/// Optional per-hop policy guard invoked BEFORE issuing the initial request and every 3xx redirect hop.
pub type RedirectHopGuard<'a> = &'a (dyn Fn(&str) -> Result<(), String> + Send + Sync);

/// Execute an HTTP request following up to `MAX_REDIRECT_HOPS` (10) redirects manually:
/// - Validates every hop with `validate_http_redirect` and DNS-rebinding SSRF guard
/// - Strips `Authorization` on origin change and `Cookie` on cross-site or HTTPS->HTTP downgrade
/// - Propagates `Set-Cookie` safely through `ManagedCookieJar`
/// - Recomputes `Sec-Fetch-Site` coherently across hops
pub async fn send_with_redirects(
    client: &wreq::Client,
    method: Method,
    url: &str,
    extra_headers: &HashMap<String, String>,
    stream: bool,
    proxy_url: Option<&str>,
    initial_jar: Option<ManagedCookieJar>,
) -> NetResult<RedirectResponse> {
    send_with_redirects_guarded(
        client,
        method,
        url,
        extra_headers,
        stream,
        proxy_url,
        initial_jar,
        None,
    )
    .await
}

/// Execute an HTTP request following up to `MAX_REDIRECT_HOPS` (10) redirects manually,
/// invoking an optional `hop_guard` BEFORE DNS lookup and BEFORE sending the initial request
/// and every 3xx redirect hop.
#[allow(clippy::too_many_arguments)]
pub async fn send_with_redirects_guarded(
    client: &wreq::Client,
    method: Method,
    url: &str,
    extra_headers: &HashMap<String, String>,
    stream: bool,
    proxy_url: Option<&str>,
    initial_jar: Option<ManagedCookieJar>,
    hop_guard: Option<RedirectHopGuard<'_>>,
) -> NetResult<RedirectResponse> {
    let parsed_origin =
        Url::parse(url).map_err(|e| NetError::permanent_http(400, format!("Invalid URL: {e}")))?;
    if !matches!(parsed_origin.scheme(), "http" | "https") {
        return Err(NetError::permanent_http(
            400,
            format!("Unsupported URL scheme: {}", parsed_origin.scheme()),
        ));
    }

    let origin_remote = !parsed_origin.host_str().is_some_and(is_internal_host);
    let mut jar = initial_jar.unwrap_or_default();
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("cookie") && !v.trim().is_empty() {
            jar.absorb_cookie_header(v, url);
        }
    }

    let mut cur_url = url.to_string();
    let mut cur_method = method;
    let mut cur_headers = extra_headers.clone();
    let mut seen_remote_hop = origin_remote;

    for hop in 0..=MAX_REDIRECT_HOPS {
        let parsed_cur = validate_http_redirect(url, &cur_url)
            .map_err(|msg| NetError::permanent_http(403, msg))?;
        seen_remote_hop |= !parsed_cur.host_str().is_some_and(is_internal_host);
        if let Some(guard) = hop_guard {
            guard(&cur_url).map_err(NetError::ProxyRequired)?;
        }
        if seen_remote_hop && proxy_url.is_none() {
            verify_literal_ip_not_internal(&parsed_cur)?;
        }
        // Prevent SSRF bypass when an ambient env proxy hostname is targeted directly (or via redirect):
        // fast-path skip when no ambient proxy env vars are set to avoid per-request allocations.
        if proxy_url.is_none()
            && has_any_env_proxy_var()
            && let Some(host) = parsed_cur.host_str()
            && !is_loopback_host(host)
        {
            let env_hosts = collect_env_proxy_hosts();
            if env_hosts.contains(&normalize_dns_key(host)) {
                resolve_host_ssrf_cached(host).await.map_err(|e| {
                    NetError::permanent_http(
                        403,
                        format!("Blocked request to internal environment proxy host: {e}"),
                    )
                })?;
            }
        }

        let hdr_map = prepare_request_headers(&cur_method, &cur_url, &cur_headers, stream, &jar);
        let has_range_hdr = hdr_map.contains_key(http::header::RANGE);
        let mut req_builder = client
            .request(cur_method.clone(), &cur_url)
            .headers(hdr_map);
        // For streaming downloads (`stream == true`) or explicit `Range` requests, keep
        // tower-http auto-decompression disabled so `Content-Encoding` stays intact in
        // `resp.headers()` for `parse_content_encoding` / `StreamDecompressor` and
        // `is_encoded_stream` properly disables Range-resume and multi-chunk splitting.
        if !stream && !has_range_hdr {
            req_builder = req_builder.gzip(true).brotli(true).deflate(true).zstd(true);
        } else {
            req_builder = req_builder
                .gzip(false)
                .brotli(false)
                .deflate(false)
                .zstd(false);
        }
        let resp = req_builder
            .send()
            .await
            .map_err(|e| map_wreq_error(e, proxy_url))?;

        // Promote the connected IP to the front of SsrfSafeResolver's DNS cache on direct hops
        if proxy_url.is_none()
            && let Some(host) = parsed_cur.host_str()
            && let Some(remote) = resp.remote_addr()
        {
            promote_working_ip(host, remote.ip());
        }

        if resp.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED && proxy_url.is_some() {
            return Err(NetError::ProxyTransport(
                "HTTP 407 Proxy Authentication Required".into(),
            ));
        }

        for sc_val in resp.headers().get_all(http::header::SET_COOKIE) {
            if let Ok(s) = sc_val.to_str() {
                jar.absorb_set_cookie(s, &cur_url);
            }
        }

        let status = resp.status();
        let is_redirect = matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        );
        if is_redirect
            && let Some(loc_hdr) = resp.headers().get(http::header::LOCATION)
            && let Ok(loc_str) = loc_hdr.to_str()
        {
            if hop == MAX_REDIRECT_HOPS {
                return Err(NetError::Other(format!(
                    "Exceeded maximum redirect hops ({MAX_REDIRECT_HOPS}) for {url}"
                )));
            }
            let next_parsed = parsed_cur
                .join(loc_str.trim())
                .map_err(|e| NetError::permanent_http(400, format!("Invalid redirect URL: {e}")))?;
            let next_url = next_parsed.to_string();
            validate_http_redirect(url, &next_url)
                .map_err(|msg| NetError::permanent_http(403, msg))?;
            validate_http_redirect(&cur_url, &next_url)
                .map_err(|msg| NetError::permanent_http(403, msg))?;
            if seen_remote_hop && next_parsed.host_str().is_none_or(is_internal_host) {
                return Err(NetError::permanent_http(
                    403,
                    format!(
                        "Blocked redirect from remote hop to internal address ({})",
                        next_parsed.host_str().unwrap_or("")
                    ),
                ));
            }
            if let Some(guard) = hop_guard {
                guard(&next_url).map_err(NetError::ProxyRequired)?;
            }

            let same_origin = same_normalized_origin(&cur_url, &next_url);
            // Strip Authorization, Proxy-Authorization, X-Api-Key, and X-Auth-Token on any origin change
            if !same_origin {
                cur_headers.retain(|k, _| {
                    !k.eq_ignore_ascii_case("authorization")
                        && !k.eq_ignore_ascii_case("proxy-authorization")
                        && !k.eq_ignore_ascii_case("x-api-key")
                        && !k.eq_ignore_ascii_case("x-auth-token")
                });
            }
            // Strip explicit Cookie headers and drop any cookies on cross-site or HTTPS->HTTP downgrade
            if !can_forward_cookies(&cur_url, &next_url) {
                cur_headers.retain(|k, _| !k.eq_ignore_ascii_case("cookie"));
                let next_https = next_parsed.scheme().eq_ignore_ascii_case("https");
                let next_host = next_parsed.host_str().unwrap_or("");
                jar.cookies.retain(|c| {
                    (!(c.secure || c.from_https) || next_https)
                        && cookie_domain_matches(&c.domain, next_host)
                });
            }
            // Apply strict-origin-when-cross-origin Referer policy and refresh Sec-Fetch-Site coherently
            let is_https_downgrade = parsed_cur.scheme().eq_ignore_ascii_case("https")
                && next_parsed.scheme().eq_ignore_ascii_case("http");
            if let Some(ref_val) = cur_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("referer"))
                .map(|(_, v)| v.clone())
            {
                let ref_is_https = Url::parse(&ref_val)
                    .map(|u| u.scheme().eq_ignore_ascii_case("https"))
                    .unwrap_or(false);
                cur_headers.retain(|k, _| !k.eq_ignore_ascii_case("sec-fetch-site"));
                if is_https_downgrade
                    || (ref_is_https && next_parsed.scheme().eq_ignore_ascii_case("http"))
                {
                    // HTTPS -> HTTP downgrade: drop Referer completely
                    cur_headers.retain(|k, _| !k.eq_ignore_ascii_case("referer"));
                } else if !same_origin {
                    // Cross-origin without downgrade: send origin-only Referer
                    let orig_ref = origin_referer(&ref_val);
                    cur_headers.retain(|k, _| !k.eq_ignore_ascii_case("referer"));
                    if !orig_ref.is_empty() {
                        cur_headers.insert("Referer".into(), orig_ref.clone());
                        cur_headers.insert(
                            "Sec-Fetch-Site".into(),
                            compute_sec_fetch_site(&next_url, &orig_ref).into(),
                        );
                    }
                } else {
                    cur_headers.insert(
                        "Sec-Fetch-Site".into(),
                        compute_sec_fetch_site(&next_url, &ref_val).into(),
                    );
                }
            } else if !same_origin {
                cur_headers.retain(|k, _| !k.eq_ignore_ascii_case("sec-fetch-site"));
            }
            if status == StatusCode::SEE_OTHER && cur_method != Method::HEAD {
                cur_method = Method::GET;
            }
            cur_url = next_url;
            continue;
        }

        let resolved_cookie_header = jar.cookie_header_for_url(&cur_url);
        return Ok(RedirectResponse {
            response: resp,
            final_url: cur_url,
            resolved_cookie_header,
            resolved_cookie_jar: jar,
            redirect_hops: hop,
        });
    }

    Err(NetError::Other(format!(
        "Exceeded maximum redirect hops ({MAX_REDIRECT_HOPS}) for {url}"
    )))
}

// ── HTTP Probing (HEAD -> Range: bytes=0-0 -> GET fallback) ────────────────────────────────

/// Metadata extracted from probing an HTTP/HTTPS target URL.
#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub status_code: u16,
    pub final_url: String,
    pub filename: String,
    pub has_content_disposition: bool,
    pub is_attachment: bool,
    pub content_length: u64,
    pub supports_range: bool,
    pub etag: String,
    pub last_modified: String,
    pub content_type: String,
    pub is_html: bool,
    pub challenge_detected: Option<String>,
    pub resolved_cookie_header: String,
    pub used_chrome_tls: bool,
}

fn extract_probe_from_response(
    resp: &wreq::Response,
    final_url: &str,
    resolved_cookie_header: String,
    used_chrome_tls: bool,
) -> ProbeResult {
    let status = resp.status().as_u16();
    let hdrs = resp.headers();
    let ctype = hdrs
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let cdisp = hdrs
        .get(http::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let content_range = hdrs
        .get(http::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let accept_ranges = hdrs
        .get(http::header::ACCEPT_RANGES)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let is_encoded = match parse_content_encoding_chain(hdrs) {
        Ok(chain) => !chain.is_empty(),
        Err(_) => true,
    };
    let parsed_cr = parse_content_range(content_range);
    let mut clen = if is_encoded {
        0
    } else {
        parsed_cr.and_then(|(_, _, tot)| tot).unwrap_or(0)
    };
    if !is_encoded && clen == 0 && status != 206 && content_range.is_empty() {
        clen = hdrs
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
    }

    let supports_range = !is_encoded
        && ((status == 200 && accept_ranges.contains("bytes"))
            || (status == 206 && parsed_cr.is_some()));
    let cd_name = parse_content_disposition(cdisp);
    let has_cd = cd_name.is_some();
    let filename = cd_name.unwrap_or_else(|| filename_from_url(final_url, &ctype));
    let is_attachment = cdisp.to_ascii_lowercase().contains("attachment");
    let is_html = ctype == "text/html" || ctype == "application/xhtml+xml";
    let etag = hdrs
        .get(http::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_strong_etag)
        .unwrap_or_default();
    let last_modified = hdrs
        .get(http::header::LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    ProbeResult {
        status_code: status,
        final_url: final_url.to_string(),
        filename,
        has_content_disposition: has_cd,
        is_attachment,
        content_length: clen,
        supports_range,
        etag,
        last_modified,
        content_type: ctype,
        is_html,
        challenge_detected: None,
        resolved_cookie_header,
        used_chrome_tls,
    }
}

async fn read_body_prefix(resp: wreq::Response, max_bytes: usize) -> Vec<u8> {
    let enc_chain = parse_content_encoding_chain_lossy(resp.headers());
    // When reading a compressed prefix (e.g. gzipped or brotli HTML error page), read slightly more
    // wire bytes so decompression yields up to `max_bytes` of plaintext.
    let wire_cap = if enc_chain.is_empty() {
        max_bytes
    } else {
        max_bytes.saturating_mul(2).min(64 * 1024)
    };
    let mut out = Vec::with_capacity(wire_cap.min(8192));
    let mut stream = resp.bytes_stream();
    while let Some(Ok(chunk)) = stream.next().await {
        let take = (wire_cap - out.len()).min(chunk.len());
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= wire_cap {
            break;
        }
    }
    decompress_bytes_bounded_chain(&out, &enc_chain, max_bytes)
}

/// Probe an HTTP/HTTPS URL using `HEAD` -> `Range: bytes=0-0` (draining 1 byte on 206) -> `GET` fallback.
pub async fn probe_http(
    url: &str,
    extra_headers: &HashMap<String, String>,
    proxy_url: Option<&str>,
    local_address: Option<&str>,
) -> NetResult<ProbeResult> {
    let mut cfg = HttpClientConfig::for_target(url, proxy_url, local_address);
    cfg.connect_timeout = Duration::from_secs(8);
    cfg.read_timeout = Some(Duration::from_secs(12));
    cfg.chrome_tls = true;
    cfg.user_agent = extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.clone());
    let client = get_or_build_http_client(&cfg)?;
    probe_http_with_client(&client, url, extra_headers, cfg.proxy_url.as_deref(), true).await
}

/// Probe an HTTP/HTTPS URL reusing an existing `wreq::Client`.
pub async fn probe_http_with_client(
    client: &wreq::Client,
    url: &str,
    extra_headers: &HashMap<String, String>,
    proxy_url: Option<&str>,
    used_chrome_tls: bool,
) -> NetResult<ProbeResult> {
    probe_http_with_client_guarded(client, url, extra_headers, proxy_url, used_chrome_tls, None)
        .await
}

/// Probe an HTTP/HTTPS URL reusing an existing `wreq::Client`, enforcing an optional
/// per-hop `hop_guard` across both the initial `HEAD`/`GET` probe and any secondary
/// `Range: bytes=0-0` probe.
pub async fn probe_http_with_client_guarded(
    client: &wreq::Client,
    url: &str,
    extra_headers: &HashMap<String, String>,
    proxy_url: Option<&str>,
    used_chrome_tls: bool,
    hop_guard: Option<RedirectHopGuard<'_>>,
) -> NetResult<ProbeResult> {
    let has_referer = extra_headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("referer"));

    // 1. Try HEAD first
    let mut head_resp: Option<RedirectResponse> = None;
    match send_with_redirects_guarded(
        client,
        Method::HEAD,
        url,
        extra_headers,
        true,
        proxy_url,
        None,
        hop_guard,
    )
    .await
    {
        Ok(mut r) => {
            if r.response.status() == StatusCode::FORBIDDEN && !has_referer {
                let mut ref_hdrs = extra_headers.clone();
                let rf = origin_referer(url);
                if !rf.is_empty() {
                    ref_hdrs.insert("Referer".into(), rf);
                }
                match send_with_redirects_guarded(
                    client,
                    Method::HEAD,
                    url,
                    &ref_hdrs,
                    true,
                    proxy_url,
                    None,
                    hop_guard,
                )
                .await
                {
                    Ok(r2) => r = r2,
                    Err(e) if e.is_permanent() || e.is_proxy_transport() => return Err(e),
                    Err(_) => {}
                }
            }
            let sc = r.response.status().as_u16();
            if !matches!(sc, 400 | 403 | 404 | 405 | 500 | 501 | 502 | 503) {
                head_resp = Some(r);
            }
        }
        Err(e) if e.is_permanent() || e.is_proxy_transport() => return Err(e),
        Err(_) => {}
    }

    // 2. If HEAD failed or returned an unhelpful status, fall back to Range: bytes=0-0 -> GET
    if head_resp.is_none() {
        let mut range_hdrs = extra_headers.clone();
        range_hdrs.insert("Range".into(), "bytes=0-0".into());
        if !has_referer {
            let rf = origin_referer(url);
            if !rf.is_empty() {
                range_hdrs.insert("Referer".into(), rf);
            }
        }
        match send_with_redirects_guarded(
            client,
            Method::GET,
            url,
            &range_hdrs,
            true,
            proxy_url,
            None,
            hop_guard,
        )
        .await
        {
            Ok(rr) => {
                let sc = rr.response.status().as_u16();
                if !matches!(sc, 400 | 403 | 405 | 416 | 501 | 503) {
                    let mut info = extract_probe_from_response(
                        &rr.response,
                        &rr.final_url,
                        rr.resolved_cookie_header,
                        used_chrome_tls,
                    );
                    if sc == 206 {
                        // Drain the 1 byte so the warm keep-alive socket returns to the pool
                        let _ = read_body_prefix(rr.response, 64).await;
                    } else {
                        if sc == 200 {
                            info.supports_range = false;
                        }
                        if info.is_html || matches!(sc, 403 | 429 | 503) {
                            let body = read_body_prefix(rr.response, 8192).await;
                            let html = String::from_utf8_lossy(&body);
                            info.challenge_detected = detect_captcha_or_challenge(&html, sc);
                        }
                    }
                    return Ok(info);
                }
            }
            Err(e) if e.is_permanent() || e.is_proxy_transport() => return Err(e),
            Err(_) => {}
        }

        // Plain GET fallback
        let mut plain_hdrs = extra_headers.clone();
        if !has_referer {
            let rf = origin_referer(url);
            if !rf.is_empty() {
                plain_hdrs.insert("Referer".into(), rf);
            }
        }
        let mut rr = send_with_redirects_guarded(
            client,
            Method::GET,
            url,
            &plain_hdrs,
            true,
            proxy_url,
            None,
            hop_guard,
        )
        .await?;
        if rr.response.status() == StatusCode::FORBIDDEN && !has_referer {
            match send_with_redirects_guarded(
                client,
                Method::GET,
                url,
                extra_headers,
                true,
                proxy_url,
                None,
                hop_guard,
            )
            .await
            {
                Ok(rr_noref) => rr = rr_noref,
                Err(e) if e.is_permanent() || e.is_proxy_transport() => return Err(e),
                Err(_) => {}
            }
        }
        let sc = rr.response.status().as_u16();
        let mut info = extract_probe_from_response(
            &rr.response,
            &rr.final_url,
            rr.resolved_cookie_header,
            used_chrome_tls,
        );
        if info.is_html || matches!(sc, 403 | 429 | 503) {
            let body = read_body_prefix(rr.response, 8192).await;
            let html = String::from_utf8_lossy(&body);
            info.challenge_detected = detect_captcha_or_challenge(&html, sc);
        }
        return Ok(info);
    }

    let head = head_resp.unwrap();
    let head_ar = head
        .response
        .headers()
        .get(http::header::ACCEPT_RANGES)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut head_info = extract_probe_from_response(
        &head.response,
        &head.final_url,
        head.resolved_cookie_header,
        used_chrome_tls,
    );

    let need_range_check = (200..300).contains(&head_info.status_code)
        && !head_info.is_html
        && !head_ar.contains("none")
        && (!head_ar.contains("bytes") || head_info.content_length == 0);

    if need_range_check {
        let same_safe_origin = same_normalized_origin(url, &head_info.final_url);
        let mut range_hdrs: HashMap<String, String> = extra_headers
            .iter()
            .filter(|(k, _)| {
                if k.eq_ignore_ascii_case("cookie") {
                    return false;
                }
                if !same_safe_origin
                    && (k.eq_ignore_ascii_case("authorization")
                        || k.eq_ignore_ascii_case("proxy-authorization")
                        || k.eq_ignore_ascii_case("x-api-key")
                        || k.eq_ignore_ascii_case("x-auth-token")
                        || k.eq_ignore_ascii_case("sec-fetch-site"))
                {
                    return false;
                }
                true
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        // Apply strict-origin-when-cross-origin to any caller-supplied Referer across HEAD redirect
        if let Some(ref_val) = range_hdrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("referer"))
            .map(|(_, v)| v.clone())
        {
            let target_is_http = Url::parse(&head_info.final_url)
                .map(|u| u.scheme().eq_ignore_ascii_case("http"))
                .unwrap_or(false);
            let orig_is_https = Url::parse(url)
                .map(|u| u.scheme().eq_ignore_ascii_case("https"))
                .unwrap_or(false);
            let ref_is_https = Url::parse(&ref_val)
                .map(|u| u.scheme().eq_ignore_ascii_case("https"))
                .unwrap_or(false);
            if target_is_http && (orig_is_https || ref_is_https) {
                range_hdrs.retain(|k, _| !k.eq_ignore_ascii_case("referer"));
            } else if !same_safe_origin {
                let orig_ref = origin_referer(&ref_val);
                range_hdrs.retain(|k, _| !k.eq_ignore_ascii_case("referer"));
                if !orig_ref.is_empty() {
                    range_hdrs.insert("Referer".into(), orig_ref);
                }
            }
        }
        range_hdrs.insert("Range".into(), "bytes=0-0".into());
        if !has_referer {
            let rf = origin_referer(&head_info.final_url);
            if !rf.is_empty() {
                range_hdrs.insert("Referer".into(), rf);
            }
        }
        // Carry exact ManagedCookieJar from HEAD response so host-only cookies are NEVER widened!
        match send_with_redirects_guarded(
            client,
            Method::GET,
            &head_info.final_url,
            &range_hdrs,
            true,
            proxy_url,
            Some(head.resolved_cookie_jar),
            hop_guard,
        )
        .await
        {
            Ok(rr) => {
                let sc = rr.response.status().as_u16();
                if (200..300).contains(&sc) {
                    let range_info = extract_probe_from_response(
                        &rr.response,
                        &rr.final_url,
                        rr.resolved_cookie_header,
                        used_chrome_tls,
                    );
                    if sc == 206 {
                        let _ = read_body_prefix(rr.response, 64).await;
                    }
                    if !range_info.is_html {
                        if sc == 206 && range_info.supports_range {
                            head_info.supports_range = true;
                            head_info.status_code = 206;
                        } else if sc == 200 || sc == 206 {
                            head_info.supports_range = false;
                        }
                        if range_info.content_length > 0 {
                            head_info.content_length = range_info.content_length;
                        }
                        if !range_info.final_url.is_empty() {
                            head_info.final_url = range_info.final_url;
                        }
                        if !range_info.etag.is_empty() && head_info.etag.is_empty() {
                            head_info.etag = range_info.etag;
                        }
                        if !range_info.last_modified.is_empty()
                            && head_info.last_modified.is_empty()
                        {
                            head_info.last_modified = range_info.last_modified;
                        }
                        if range_info.has_content_disposition || range_info.is_attachment {
                            head_info.has_content_disposition = head_info.has_content_disposition
                                || range_info.has_content_disposition;
                            head_info.is_attachment =
                                head_info.is_attachment || range_info.is_attachment;
                            if !range_info.filename.is_empty() {
                                head_info.filename = range_info.filename;
                            }
                        }
                        if !range_info.resolved_cookie_header.is_empty() {
                            head_info.resolved_cookie_header = range_info.resolved_cookie_header;
                        }
                    }
                }
            }
            Err(e) if e.is_permanent() || e.is_proxy_transport() => return Err(e),
            Err(_) => {}
        }
    }

    Ok(head_info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_disposition_rfc5987_and_quoted() {
        assert_eq!(
            parse_content_disposition("attachment; filename*=UTF-8''my%20file%20%E2%9C%93.zip")
                .as_deref(),
            Some("my file ✓.zip")
        );
        assert_eq!(
            parse_content_disposition(r#"attachment; filename="archive \"v2\".tar.gz""#).as_deref(),
            Some("archive _v2_.tar.gz")
        );
        assert_eq!(
            parse_content_disposition("inline; filename=report.pdf").as_deref(),
            Some("report.pdf")
        );
    }

    #[test]
    fn etag_and_content_range_parsing() {
        assert_eq!(
            parse_strong_etag(r#""abc123""#).as_deref(),
            Some(r#""abc123""#)
        );
        assert!(parse_strong_etag(r#"W/"abc123""#).is_none());
        assert_eq!(
            parse_content_range("bytes 0-0/1048576"),
            Some((0, Some(0), Some(1048576)))
        );
        assert_eq!(
            parse_content_range("bytes 100-199/*"),
            Some((100, Some(199), None))
        );
    }

    #[test]
    fn parse_content_range_enforces_overflow_and_rfc9110_invariants() {
        // Valid ranges (closed, single-byte, open-ended, unknown total `*`, u64::MAX boundary)
        assert_eq!(
            parse_content_range("bytes 0-9/10"),
            Some((0, Some(9), Some(10)))
        );
        assert_eq!(
            parse_content_range("bytes 0-0/1"),
            Some((0, Some(0), Some(1)))
        );
        assert_eq!(
            parse_content_range("bytes 0-99/*"),
            Some((0, Some(99), None))
        );
        assert_eq!(
            parse_content_range("bytes 0-/10"),
            Some((0, None, Some(10)))
        );
        assert_eq!(parse_content_range("bytes 50-/*"), Some((50, None, None)));
        assert_eq!(
            parse_content_range(&format!("bytes 0-{}/{}", u64::MAX - 1, u64::MAX)),
            Some((0, Some(u64::MAX - 1), Some(u64::MAX)))
        );

        // u64 overflows in start, end, and total must all return None (never silently become `*`!)
        assert_eq!(
            parse_content_range(
                "bytes 18446744073709551616-18446744073709551617/18446744073709551618"
            ),
            None
        );
        assert_eq!(parse_content_range("bytes 0-18446744073709551616/*"), None);
        assert_eq!(
            parse_content_range("bytes 0-99999999999999999999/100"),
            None
        );
        assert_eq!(parse_content_range("bytes 0-99/18446744073709551616"), None);
        assert_eq!(parse_content_range("bytes 0-99/99999999999999999999"), None);

        // Inverted ranges (end < start)
        assert_eq!(parse_content_range("bytes 100-50/500"), None);
        assert_eq!(parse_content_range("bytes 100-50/*"), None);

        // Impossible totals (total <= end or total <= start)
        assert_eq!(parse_content_range("bytes 0-999/50"), None);
        assert_eq!(parse_content_range("bytes 100-199/50"), None);
        assert_eq!(parse_content_range("bytes 0-0/0"), None);
        assert_eq!(parse_content_range("bytes 0-10/10"), None);
        assert_eq!(parse_content_range("bytes 10-/10"), None);
        assert_eq!(
            parse_content_range(&format!("bytes 0-{}/{}", u64::MAX, u64::MAX)),
            None
        );
    }

    #[test]
    fn sec_fetch_site_and_cookie_jar_scoping() {
        assert_eq!(
            compute_sec_fetch_site("https://cdn.example.com/a", "https://www.example.com/p"),
            "same-site"
        );
        assert_eq!(
            compute_sec_fetch_site("https://example.com/a", "https://example.com/b"),
            "same-origin"
        );
        assert_eq!(
            compute_sec_fetch_site("https://other.net/a", "https://example.com/b"),
            "cross-site"
        );

        let mut jar = ManagedCookieJar::new();
        jar.absorb_set_cookie(
            "sid=abc123; Domain=.example.com; Path=/; Secure",
            "https://dl.example.com/1",
        );
        assert_eq!(
            jar.cookie_header_for_url("https://cdn.example.com/file.bin"),
            "sid=abc123"
        );
        // Secure cookie must not be sent over plain HTTP
        assert_eq!(
            jar.cookie_header_for_url("http://cdn.example.com/file.bin"),
            ""
        );
        // Non-Secure cookie received over HTTPS MUST ALSO never downgrade to plain HTTP!
        jar.absorb_set_cookie(
            "plain_from_https=secret; Domain=.example.com; Path=/",
            "https://dl.example.com/1",
        );
        assert!(
            jar.cookie_header_for_url("https://cdn.example.com/file.bin")
                .contains("plain_from_https=secret")
        );
        assert_eq!(
            jar.cookie_header_for_url("http://cdn.example.com/file.bin"),
            ""
        );
        // Cross-site host must not receive cookie
        assert_eq!(jar.cookie_header_for_url("https://evil.org/file.bin"), "");

        // absorb_cookie_header on a public suffix (e.g. s3.amazonaws.com, github.io, onrender.com)
        // MUST fall back to host-only and NEVER leak to sibling/child tenants!
        let mut suffix_jar = ManagedCookieJar::new();
        suffix_jar.absorb_cookie_header("tok=secret", "https://s3.amazonaws.com/root");
        assert_eq!(
            suffix_jar.cookie_header_for_url("https://s3.amazonaws.com/other"),
            "tok=secret"
        );
        assert_eq!(
            suffix_jar.cookie_header_for_url("https://bucket.s3.amazonaws.com/other"),
            ""
        );

        let mut bucket_jar = ManagedCookieJar::new();
        bucket_jar.absorb_cookie_header("b=1", "https://bucket1.s3.amazonaws.com/a");
        assert_eq!(
            bucket_jar.cookie_header_for_url("https://bucket1.s3.amazonaws.com/b"),
            "b=1"
        );
        assert_eq!(
            bucket_jar.cookie_header_for_url("https://bucket2.s3.amazonaws.com/b"),
            ""
        );

        // IPv4-mapped IPv6 literal must stay host-only
        let mut ip_jar = ManagedCookieJar::new();
        ip_jar.absorb_cookie_header("ipk=9", "https://[::ffff:93.184.216.34]/a");
        assert_eq!(
            ip_jar.cookie_header_for_url("https://[::ffff:93.184.216.34]/b"),
            "ipk=9"
        );
        assert_eq!(
            ip_jar.cookie_header_for_url("https://other.example.com/b"),
            ""
        );
    }

    #[tokio::test]
    async fn ssrf_safe_resolver_blocks_internal_ips_and_fails_closed() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use wreq::dns::{Name, Resolve};

        // Mixed public + internal IP -> rejected!
        let mixed = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
        ];
        assert!(validate_resolved_addrs("rebind.example.com", mixed).is_err());

        // 6to4 and cloud metadata -> rejected!
        let meta = vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            80,
        )];
        assert!(validate_resolved_addrs("rebind.example.com", meta).is_err());
        let sixto4 = vec![SocketAddr::new(
            IpAddr::V6("2002:7f00:0001::1".parse::<Ipv6Addr>().unwrap()),
            443,
        )];
        assert!(validate_resolved_addrs("rebind.example.com", sixto4).is_err());

        // Public IP only -> allowed
        let pub_only = vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            443,
        )];
        assert!(validate_resolved_addrs("example.com", pub_only).is_ok());

        // Empty -> fail closed
        assert!(validate_resolved_addrs("example.com", vec![]).is_err());

        // Explicit loopback host allowed for loopback IP
        let lo = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)];
        assert!(validate_resolved_addrs("localhost", lo).is_ok());

        // Live resolver resolves localhost and fails closed on invalid domain
        let resolver = SsrfSafeResolver;
        let lo_res = resolver.resolve(Name::from("localhost")).await;
        assert!(lo_res.is_ok(), "localhost must resolve: {:?}", lo_res.err());
        let bad_res = resolver
            .resolve(Name::from("definitely-nonexistent-host.invalid"))
            .await;
        assert!(bad_res.is_err(), "DNS lookup failure must fail closed");

        // Literal IP SSRF guard also fails closed on internal IPs
        let bad_ip_url = Url::parse("http://169.254.169.254/latest/meta-data/").unwrap();
        assert!(verify_literal_ip_not_internal(&bad_ip_url).is_err());
        let ok_ip_url = Url::parse("https://93.184.216.34/file.bin").unwrap();
        assert!(verify_literal_ip_not_internal(&ok_ip_url).is_ok());
    }

    #[test]
    fn chrome_tls_host_cache_eviction_and_lookup() {
        clear_chrome_tls_hosts();
        mark_chrome_tls_host("https://cdn.filehost.example/dl/1");
        assert!(is_chrome_tls_host("cdn.filehost.example"));
        assert!(!is_chrome_tls_host("other.example"));

        for i in 0..140 {
            mark_chrome_tls_host(&format!("host{i}.example.com"));
        }
        assert!(chrome_tls_cache().lock().entries.len() <= CHROME_TLS_CACHE_CAP);
        clear_chrome_tls_hosts();
    }

    #[test]
    fn challenge_detector_identifies_cloudflare_and_captcha() {
        assert!(detect_captcha_or_challenge("<title>Just a moment...</title>", 403).is_some());
        assert!(
            detect_captcha_or_challenge("<div>Please verify that you are human</div>", 200)
                .is_some()
        );
        assert!(detect_captcha_or_challenge("<html><body>Hello file</body></html>", 200).is_none());
    }

    #[test]
    fn invalid_proxy_url_fails_closed_while_loopback_and_empty_succeed() {
        // 1. Non-loopback target with invalid non-empty proxy_url MUST preserve it and fail closed!
        for bad_proxy in [
            "ftp://bad-scheme.example:21",
            "not a valid proxy url",
            "http://",
        ] {
            let cfg = HttpClientConfig::for_target(
                "https://example.com/file.bin",
                Some(bad_proxy),
                Some("127.0.0.1"),
            );
            assert_eq!(cfg.proxy_url.as_deref(), Some(bad_proxy));
            assert!(cfg.local_address.is_none());
            let res = build_http_client(&cfg);
            assert!(
                matches!(res, Err(NetError::ProxyTransport(_))),
                "expected NetError::ProxyTransport for '{bad_proxy}', got: {:?}",
                res.err()
            );
        }

        // 2. Direct build_http_client with manually constructed invalid proxy_url MUST fail closed!
        let direct_bad = HttpClientConfig {
            proxy_url: Some("ftp://invalid:21".into()),
            ..Default::default()
        };
        assert!(matches!(
            build_http_client(&direct_bad),
            Err(NetError::ProxyTransport(_))
        ));

        // 3. Loopback target bypasses proxy_url even if configured proxy_url is invalid
        let lb_cfg = HttpClientConfig::for_target(
            "http://127.0.0.1:8080/local.bin",
            Some("ftp://bad-scheme.example:21"),
            Some("127.0.0.1"),
        );
        assert!(lb_cfg.proxy_url.is_none());
        assert!(lb_cfg.local_address.is_none());
        assert!(build_http_client(&lb_cfg).is_ok());

        // 4. None or whitespace-only proxy_url succeeds cleanly (and keeps local_address)
        let ws_cfg = HttpClientConfig::for_target(
            "https://example.com/file.bin",
            Some("   \t "),
            Some("127.0.0.1"),
        );
        assert!(ws_cfg.proxy_url.is_none());
        assert_eq!(ws_cfg.local_address.as_deref(), Some("127.0.0.1"));
        assert!(build_http_client(&ws_cfg).is_ok());

        let none_cfg = HttpClientConfig::for_target("https://example.com/file.bin", None, None);
        assert!(none_cfg.proxy_url.is_none());
        assert!(build_http_client(&none_cfg).is_ok());
    }

    #[tokio::test]
    async fn send_with_redirects_strips_authorization_and_proxy_authorization_on_origin_change() {
        use std::sync::Arc;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = listener_b.local_addr().unwrap().port();
        let hdrs_b = Arc::new(Mutex::new(HashMap::<String, String>::new()));
        let hdrs_b_srv = hdrs_b.clone();

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener_b.accept().await {
                let mut reader = BufReader::new(&mut sock);
                let mut line = String::new();
                let _ = reader.read_line(&mut line).await;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0
                        || line == "\r\n"
                        || line == "\n"
                    {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        hdrs_b_srv
                            .lock()
                            .insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                drop(reader);
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
            }
        });

        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_a = listener_a.local_addr().unwrap().port();
        let hdrs_a = Arc::new(Mutex::new(HashMap::<String, String>::new()));
        let hdrs_a_srv = hdrs_a.clone();

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener_a.accept().await {
                let mut reader = BufReader::new(&mut sock);
                let mut line = String::new();
                let _ = reader.read_line(&mut line).await;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0
                        || line == "\r\n"
                        || line == "\n"
                    {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        hdrs_a_srv
                            .lock()
                            .insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                drop(reader);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = build_http_client(&HttpClientConfig::for_target(
            &format!("http://127.0.0.1:{port_a}/start"),
            None,
            None,
        ))
        .unwrap();
        let mut extra = HashMap::new();
        extra.insert("Authorization".into(), "Bearer origin-secret".into());
        extra.insert(
            "Proxy-Authorization".into(),
            "Basic cHJveHk6c2VjcmV0".into(),
        );
        extra.insert("X-Keep".into(), "preserved".into());

        let rr = send_with_redirects(
            &client,
            Method::GET,
            &format!("http://127.0.0.1:{port_a}/start"),
            &extra,
            true,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(rr.response.status().as_u16(), 200);
        assert_eq!(rr.redirect_hops, 1);

        let seen_a = hdrs_a.lock().clone();
        assert_eq!(
            seen_a.get("authorization").map(String::as_str),
            Some("Bearer origin-secret")
        );
        assert_eq!(
            seen_a.get("proxy-authorization").map(String::as_str),
            Some("Basic cHJveHk6c2VjcmV0")
        );

        let seen_b = hdrs_b.lock().clone();
        assert_eq!(seen_b.get("x-keep").map(String::as_str), Some("preserved"));
        assert!(
            !seen_b.contains_key("authorization"),
            "Authorization must be stripped on cross-origin redirect: {seen_b:?}"
        );
        assert!(
            !seen_b.contains_key("proxy-authorization"),
            "Proxy-Authorization must be stripped on cross-origin redirect: {seen_b:?}"
        );
    }

    #[tokio::test]
    async fn probe_supports_range_rejects_non_200_206_and_malformed_206_content_range() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    drop(reader);

                    let resp = match path.as_str() {
                        "/s204" => {
                            "HTTP/1.1 204 No Content\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n"
                        }
                        "/s302" => {
                            "HTTP/1.1 302 Found\r\nAccept-Ranges: bytes\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        "/bad206_no_ar" => {
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes invalid\r\nContent-Length: 1\r\nConnection: close\r\n\r\nX"
                        }
                        "/bad206_with_ar" => {
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes 10-5/100\r\nContent-Length: 1\r\nConnection: close\r\n\r\nX"
                        }
                        "/head_then_bad206" if method == "HEAD" => {
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        "/head_then_bad206" => {
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes garbage\r\nContent-Length: 1\r\nConnection: close\r\n\r\nX"
                        }
                        "/head_then_good206" if method == "HEAD" => {
                            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"
                        }
                        "/head_then_good206" => {
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-0/100\r\nContent-Length: 1\r\nConnection: close\r\n\r\nX"
                        }
                        _ => {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        let client = build_http_client(&HttpClientConfig::for_target(&base, None, None)).unwrap();
        let empty = HashMap::new();

        for path in ["/s204", "/s302", "/bad206_no_ar", "/bad206_with_ar"] {
            let u = format!("{base}{path}");
            let rr = send_with_redirects(&client, Method::GET, &u, &empty, true, None, None)
                .await
                .unwrap();
            let info =
                extract_probe_from_response(&rr.response, &rr.final_url, String::new(), false);
            assert!(
                !info.supports_range,
                "{path} must yield supports_range == false, got true (status={})",
                info.status_code
            );
        }

        // probe_http_with_client: HEAD 200 (Accept-Ranges: bytes, len=0) -> Range 206 malformed CR => supports_range == false
        let bad_probe = probe_http_with_client(
            &client,
            &format!("{base}/head_then_bad206"),
            &empty,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(
            !bad_probe.supports_range,
            "HEAD followed by malformed 206 Content-Range must yield supports_range == false"
        );

        // probe_http_with_client: HEAD 200 (no Accept-Ranges) -> valid 206 CR => supports_range == true
        let good_probe = probe_http_with_client(
            &client,
            &format!("{base}/head_then_good206"),
            &empty,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(good_probe.supports_range);
        assert_eq!(good_probe.status_code, 206);
        assert_eq!(good_probe.content_length, 100);
    }

    #[tokio::test]
    async fn guarded_redirects_and_probes_block_3xx_hops_before_requesting_target() {
        use std::sync::Arc;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    drop(reader);

                    let resp = match path.as_str() {
                        "/redir" => {
                            "HTTP/1.1 302 Found\r\nLocation: https://third-party.example/file.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        "/head_ok_range_redir" if method == "HEAD" => {
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"
                        }
                        "/head_ok_range_redir" => {
                            "HTTP/1.1 302 Found\r\nLocation: https://third-party.example/range.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        _ => {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let checked = Arc::new(Mutex::new(Vec::<String>::new()));
        let checked_cb = Arc::clone(&checked);
        let guard = move |u: &str| -> Result<(), String> {
            checked_cb.lock().push(u.to_string());
            if is_loopback_url(u) {
                Ok(())
            } else {
                Err("Always-Proxy blocked non-loopback hop".into())
            }
        };

        let base = format!("http://127.0.0.1:{port}");
        let client = build_http_client(&HttpClientConfig::for_target(&base, None, None)).unwrap();
        let empty = HashMap::new();

        // 1. Direct send_with_redirects_guarded blocks the 302 hop before contacting third-party.example
        let res = send_with_redirects_guarded(
            &client,
            Method::GET,
            &format!("{base}/redir"),
            &empty,
            false,
            None,
            None,
            Some(&guard),
        )
        .await;
        assert!(
            matches!(res, Err(NetError::ProxyRequired(_))),
            "expected ProxyRequired on 302 hop, got: {:?}",
            res.err()
        );
        assert!(
            checked
                .lock()
                .iter()
                .any(|u| u == "https://third-party.example/file.bin")
        );

        // 2. probe_http_with_client_guarded blocks 302 on HEAD immediately (no fallback GET!)
        let res_probe = probe_http_with_client_guarded(
            &client,
            &format!("{base}/redir"),
            &empty,
            None,
            false,
            Some(&guard),
        )
        .await;
        assert!(
            matches!(res_probe, Err(NetError::ProxyRequired(_))),
            "expected ProxyRequired on HEAD 302 probe, got: {res_probe:?}"
        );

        // 3. probe_http_with_client_guarded ALSO enforces hop_guard on secondary Range: bytes=0-0 probe!
        let res_range = probe_http_with_client_guarded(
            &client,
            &format!("{base}/head_ok_range_redir"),
            &empty,
            None,
            false,
            Some(&guard),
        )
        .await;
        assert!(
            matches!(res_range, Err(NetError::ProxyRequired(_))),
            "expected ProxyRequired on secondary Range 302 probe, got: {res_range:?}"
        );
        assert!(
            checked
                .lock()
                .iter()
                .any(|u| u == "https://third-party.example/range.bin")
        );
    }

    #[tokio::test]
    async fn send_with_redirects_guarded_blocks_internal_to_remote_to_internal_ssrf_and_runs_dns_guard()
     {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        // 1. Secret internal listener that must NEVER be reached after traversing a remote hop
        let secret_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let secret_port = secret_listener.local_addr().unwrap().port();
        let secret_hits = Arc::new(AtomicUsize::new(0));
        let secret_hits_srv = Arc::clone(&secret_hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = secret_listener.accept().await {
                secret_hits_srv.fetch_add(1, Ordering::SeqCst);
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET",
                    )
                    .await;
            }
        });

        // 2. Local origin listener (in case loopback bypasses proxy) AND mock HTTP proxy
        // simulating internal -> remote -> internal AND legitimate internal -> internal chains
        // completely offline without external DNS.
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let origin_port_copy = origin_port;
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin_listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let path = req_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    drop(reader);

                    let resp = match path.as_str() {
                        "/to_meta" => "HTTP/1.1 302 Found\r\nLocation: http://remote.example/hop_meta\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        "/to_loopback" => "HTTP/1.1 302 Found\r\nLocation: http://remote.example/hop_loopback\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        "/to_chain_meta" => "HTTP/1.1 302 Found\r\nLocation: http://remote1.example/step2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        "/local1" => format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{origin_port_copy}/local2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        ),
                        "/local2" => "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nLOCAL_OK".to_string(),
                        "/to_invalid_dns" => "HTTP/1.1 302 Found\r\nLocation: http://aether-ssrf-test-nonexistent.invalid/payload\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let seen_proxy_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_proxy_srv = Arc::clone(&seen_proxy_targets);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = proxy_listener.accept().await {
                let seen_srv = Arc::clone(&seen_proxy_srv);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                    seen_srv.lock().push(target.clone());
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    drop(reader);

                    let resp = if target.ends_with("/to_meta") {
                        "HTTP/1.1 302 Found\r\nLocation: http://remote.example/hop_meta\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if target.ends_with("/to_loopback") {
                        "HTTP/1.1 302 Found\r\nLocation: http://remote.example/hop_loopback\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if target.ends_with("/to_chain_meta") {
                        "HTTP/1.1 302 Found\r\nLocation: http://remote1.example/step2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if target == "http://remote1.example/step2" {
                        "HTTP/1.1 302 Found\r\nLocation: http://remote2.example/step3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if target == "http://remote2.example/step3"
                        || target == "http://remote.example/hop_meta"
                    {
                        "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if target == "http://remote.example/hop_loopback" {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{secret_port}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else if target.ends_with("/local1") {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{origin_port}/local2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else if target.ends_with("/local2") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nLOCAL_OK"
                            .to_string()
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let proxied_client = build_http_client(&HttpClientConfig {
            proxy_url: Some(proxy_url.clone()),
            ..Default::default()
        })
        .unwrap();
        let empty = HashMap::new();

        // A. internal -> remote -> metadata IP (169.254.169.254) MUST be blocked with HTTP 403
        for path in ["/to_meta", "/to_loopback", "/to_chain_meta"] {
            let start = format!("http://127.0.0.1:{origin_port}{path}");
            let res = send_with_redirects_guarded(
                &proxied_client,
                Method::GET,
                &start,
                &empty,
                false,
                Some(proxy_url.as_str()),
                None,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(NetError::PermanentHttp { status: 403, .. })),
                "{path}: expected PermanentHttp 403 on internal->remote->internal chain, got: {:?}",
                res.err()
            );
        }

        // B. Legitimate internal -> internal redirect MUST still succeed
        let ok_rr = send_with_redirects_guarded(
            &proxied_client,
            Method::GET,
            &format!("http://127.0.0.1:{origin_port}/local1"),
            &empty,
            false,
            Some(proxy_url.as_str()),
            None,
            None,
        )
        .await
        .expect("internal -> internal redirect should remain allowed");
        assert_eq!(ok_rr.response.status().as_u16(), 200);
        assert_eq!(ok_rr.redirect_hops, 1);

        assert_eq!(
            secret_hits.load(Ordering::SeqCst),
            0,
            "secret internal listener must never receive a request"
        );
        let seen = seen_proxy_targets.lock().clone();
        assert!(
            !seen
                .iter()
                .any(|t| t.contains("169.254.169.254") || t.contains("/secret")),
            "blocked internal targets must never be requested through proxy: {seen:?}"
        );

        // C. Direct (proxy_url = None) internal -> remote hop MUST run verify_dns_not_internal
        // on the remote hop (previously skipped whenever origin was internal!)
        let direct_client = build_http_client(&HttpClientConfig::for_target(
            &format!("http://127.0.0.1:{origin_port}/to_invalid_dns"),
            None,
            None,
        ))
        .unwrap();
        let dns_err = send_with_redirects_guarded(
            &direct_client,
            Method::GET,
            &format!("http://127.0.0.1:{origin_port}/to_invalid_dns"),
            &empty,
            false,
            None,
            None,
            None,
        )
        .await
        .err()
        .expect("internal -> unresolvable remote hop must fail closed in verify_dns_not_internal");
        assert!(
            dns_err
                .to_string()
                .contains("DNS lookup failed for aether-ssrf-test-nonexistent.invalid")
                || dns_err.to_string().contains(
                    "DNS lookup returned no addresses for aether-ssrf-test-nonexistent.invalid"
                ),
            "expected verify_dns_not_internal error on remote hop from internal origin, got: {dns_err}"
        );
    }

    #[tokio::test]
    async fn send_with_redirects_407_and_probe_propagates_permanent_and_proxy_transport_errors() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        // Direct loopback server testing direct 407 + all probe fallback/secondary branches
        let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_port = direct_listener.local_addr().unwrap().port();
        let plain_get_hits = Arc::new(AtomicUsize::new(0));
        let pg_srv = Arc::clone(&plain_get_hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = direct_listener.accept().await {
                let pg_srv = Arc::clone(&pg_srv);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();
                    let mut has_referer = false;
                    let mut has_range = false;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        let low = line.to_ascii_lowercase();
                        if low.starts_with("referer:") {
                            has_referer = true;
                        } else if low.starts_with("range:") {
                            has_range = true;
                        }
                    }
                    drop(reader);

                    let resp = match path.as_str() {
                        "/direct_407" => {
                            "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        // Branch 1: HEAD 403 -> Referer HEAD retry redirects to file:// (PermanentHttp 403)
                        "/head_403_ref_ssrf" if method == "HEAD" && !has_referer => {
                            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        "/head_403_ref_ssrf" if method == "HEAD" && has_referer => {
                            "HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        // Branch 2: HEAD 405 -> Range: bytes=0-0 fallback redirects to file:// (PermanentHttp 403)
                        "/head_405_range_ssrf" if method == "HEAD" => {
                            "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        "/head_405_range_ssrf" if has_range => {
                            "HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        "/head_405_range_ssrf" => {
                            pg_srv.fetch_add(1, Ordering::SeqCst);
                            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nFAIL"
                        }
                        // Branch 3: HEAD 405 -> Range 405 -> Plain GET 403 (with Referer) -> no-Referer GET retry redirects to file://
                        "/get_403_noref_ssrf" if method == "HEAD" || has_range => {
                            "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        "/get_403_noref_ssrf" if has_referer => {
                            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        "/get_403_noref_ssrf" => {
                            "HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        // Branch 4: HEAD 200 (no Accept-Ranges) -> secondary Range: bytes=0-0 redirects to file://
                        "/head_ok_range_ssrf" if method == "HEAD" => {
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n"
                        }
                        "/head_ok_range_ssrf" => {
                            "HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        _ => {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        // Mock HTTP proxy testing proxied 407 + SSRF redirect to 169.254.169.254 on secondary Range probe
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = proxy_listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let target = parts.next().unwrap_or("").to_string();
                    let mut has_range = false;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if line.to_ascii_lowercase().starts_with("range:") {
                            has_range = true;
                        }
                    }
                    drop(reader);

                    let resp = if target.ends_with("/proxied_407") {
                        "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nSet-Cookie: leaked=1; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else if target.ends_with("/head_ok_range_meta_ssrf") && method == "HEAD" {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 2048\r\nConnection: close\r\n\r\n"
                    } else if target.ends_with("/head_ok_range_meta_ssrf") && has_range {
                        "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else if target.ends_with("/head_ok_range_407") && method == "HEAD" {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 2048\r\nConnection: close\r\n\r\n"
                    } else if target.ends_with("/head_ok_range_407") && has_range {
                        "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else if target.ends_with("/head_405_range_407") && method == "HEAD" {
                        "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else if target.ends_with("/head_405_range_407") && has_range {
                        "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let base = format!("http://127.0.0.1:{direct_port}");
        let direct_client =
            build_http_client(&HttpClientConfig::for_target(&base, None, None)).unwrap();
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let proxied_client = build_http_client(&HttpClientConfig {
            proxy_url: Some(proxy_url.clone()),
            ..Default::default()
        })
        .unwrap();
        let empty = HashMap::new();

        // 1. Proxied 407 -> NetError::ProxyTransport; Direct 407 -> Ok(RedirectResponse)
        let proxied_407 = send_with_redirects_guarded(
            &proxied_client,
            Method::GET,
            "http://remote.example/proxied_407",
            &empty,
            false,
            Some(proxy_url.as_str()),
            None,
            None,
        )
        .await;
        assert!(
            matches!(proxied_407, Err(NetError::ProxyTransport(ref m)) if m.contains("407")),
            "expected ProxyTransport(407) for proxied 407, got: {:?}",
            proxied_407.err()
        );

        let direct_407 = send_with_redirects_guarded(
            &direct_client,
            Method::GET,
            &format!("{base}/direct_407"),
            &empty,
            false,
            None,
            None,
            None,
        )
        .await
        .expect("direct 407 with proxy_url=None must still return Ok");
        assert_eq!(
            direct_407.response.status(),
            StatusCode::PROXY_AUTHENTICATION_REQUIRED
        );

        // 2. probe_http_with_client_guarded propagates PermanentHttp across all 4 secondary/fallback branches
        for path in [
            "/head_403_ref_ssrf",
            "/head_405_range_ssrf",
            "/get_403_noref_ssrf",
            "/head_ok_range_ssrf",
        ] {
            let res = probe_http_with_client_guarded(
                &direct_client,
                &format!("{base}{path}"),
                &empty,
                None,
                false,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(NetError::PermanentHttp { status: 403, .. })),
                "{path}: expected PermanentHttp(403) instead of swallowing, got: {res:?}"
            );
        }
        assert_eq!(
            plain_get_hits.load(Ordering::SeqCst),
            0,
            "HEAD 405 -> Range SSRF failure must NOT fall through to Plain GET"
        );

        // 3. Secondary Range: bytes=0-0 redirecting to internal metadata IP (169.254.169.254)
        //    must return PermanentHttp(403) instead of swallowing into Ok(head_info)!
        let meta_ssrf = probe_http_with_client_guarded(
            &proxied_client,
            "http://remote.example/head_ok_range_meta_ssrf",
            &empty,
            Some(proxy_url.as_str()),
            false,
            None,
        )
        .await;
        assert!(
            matches!(meta_ssrf, Err(NetError::PermanentHttp { status: 403, .. })),
            "secondary Range redirect to 169.254.169.254 must return PermanentHttp(403), got: {meta_ssrf:?}"
        );

        // 4. Secondary/fallback Range returning proxied 407 must propagate ProxyTransport (not swallow!)
        for url in [
            "http://remote.example/head_ok_range_407",
            "http://remote.example/head_405_range_407",
        ] {
            let res = probe_http_with_client_guarded(
                &proxied_client,
                url,
                &empty,
                Some(proxy_url.as_str()),
                false,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(NetError::ProxyTransport(ref m)) if m.contains("407")),
                "{url}: expected ProxyTransport(407) instead of swallowing, got: {res:?}"
            );
        }
    }

    #[test]
    fn redacting_debug_hides_proxy_passwords_and_cookie_values() {
        let cfg = HttpClientConfig {
            proxy_url: Some("socks5h://alice:SuperSecretPass99@proxy.example:1080".into()),
            force_http1: true,
            ..Default::default()
        };
        let dbg_cfg = format!("{cfg:?}");
        assert!(
            !dbg_cfg.contains("SuperSecretPass99"),
            "HttpClientConfig Debug leaked proxy password: {dbg_cfg}"
        );
        assert!(dbg_cfg.contains("force_http1: true"));

        let mut jar = ManagedCookieJar::new();
        jar.absorb_set_cookie(
            "session_id=UltraSecretCookieToken42; Path=/; Secure",
            "https://example.com/login",
        );
        let dbg_jar = format!("{jar:?}");
        assert!(
            !dbg_jar.contains("UltraSecretCookieToken42"),
            "ManagedCookieJar Debug leaked cookie value: {dbg_jar}"
        );
        assert!(dbg_jar.contains("session_id"));
        assert!(dbg_jar.contains("<redacted>"));
    }

    #[test]
    fn infer_tls_profile_detects_safari_vs_chrome_and_edge() {
        assert_eq!(infer_tls_profile(None), Profile::Chrome136);
        assert_eq!(
            infer_tls_profile(Some(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
            )),
            Profile::Safari18
        );
        assert_eq!(
            infer_tls_profile(Some(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
            )),
            Profile::Chrome136
        );
        assert_eq!(
            infer_tls_profile(Some(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36 Edg/136.0.0.0"
            )),
            Profile::Chrome136
        );
    }

    #[test]
    fn dns_cache_lru_ttl_promote_and_clear_work_cleanly() {
        clear_dns_cache();
        let now = Instant::now();
        {
            let mut cache = dns_cache().lock();
            cache.insert(
                "cdn.example".into(),
                DnsCacheOutcome::Positive(vec![
                    "93.184.216.34".parse().unwrap(),
                    "93.184.216.35".parse().unwrap(),
                ]),
                DNS_POSITIVE_TTL,
                now,
            );
        }
        promote_working_ip("cdn.example.", "93.184.216.35".parse().unwrap());
        {
            let mut cache = dns_cache().lock();
            let hit = cache.get("cdn.example", Instant::now());
            match hit {
                Some(DnsCacheOutcome::Positive(ips)) => {
                    assert_eq!(
                        ips,
                        vec![
                            "93.184.216.35".parse::<IpAddr>().unwrap(),
                            "93.184.216.34".parse::<IpAddr>().unwrap()
                        ]
                    );
                }
                _ => panic!("expected positive DNS cache hit"),
            }
            // Promoting an IP not in the validated list must NOT inject unvalidated IPs
            cache.promote_working_ip("cdn.example", "127.0.0.1".parse().unwrap());
            let hit2 = cache.get("cdn.example", Instant::now());
            match hit2 {
                Some(DnsCacheOutcome::Positive(ips)) => {
                    assert!(!ips.contains(&"127.0.0.1".parse::<IpAddr>().unwrap()));
                }
                _ => panic!("expected positive DNS cache hit"),
            }
            // LRU bound enforcement (<= 512 entries)
            for i in 0..(DNS_CACHE_CAP + 32) {
                cache.insert(
                    format!("host-{i}.example"),
                    DnsCacheOutcome::Positive(vec!["93.184.216.34".parse().unwrap()]),
                    DNS_POSITIVE_TTL,
                    Instant::now(),
                );
            }
            assert!(cache.entries.len() <= DNS_CACHE_CAP);
        }
        clear_dns_cache();
        assert!(dns_cache().lock().entries.is_empty());
    }

    #[test]
    fn client_pool_reuses_and_separates_force_http1_and_safari_configs() {
        // Test pool key differentiation directly so parallel tests sharing the global pool
        // cannot race assertions.
        let mut local_pool = ClientPoolCache::new();
        let cfg_h2 = HttpClientConfig::default();
        let cfg_h1 = HttpClientConfig {
            force_http1: true,
            ..Default::default()
        };
        let mut cfg_safari = cfg_h1.clone();
        cfg_safari.user_agent = Some(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15"
                .into(),
        );

        let key_of = |c: &HttpClientConfig| ClientPoolKey {
            proxy_url: c.proxy_url.clone(),
            local_address: c.local_address.clone(),
            chrome_tls: c.chrome_tls,
            identity_encoding: c.identity_encoding,
            force_http1: c.force_http1,
            trust_env_proxy: c.trust_env_proxy,
            env_proxy_fingerprint: String::new(),
            pool_max_idle_per_host: c.pool_max_idle_per_host,
            accept_invalid_certs: false,
            ca_fingerprint: String::new(),
            tls_profile: tls_profile_tag(c.chrome_tls, c.user_agent.as_deref()),
            connect_timeout_ms: c.connect_timeout.as_millis(),
            read_timeout_ms: c.read_timeout.map(|d| d.as_millis()),
            timeout_ms: c.timeout.map(|d| d.as_millis()),
        };

        let k_h2 = key_of(&cfg_h2);
        let k_h1 = key_of(&cfg_h1);
        let k_safari = key_of(&cfg_safari);
        assert!(k_h2 != k_h1);
        assert!(k_h1 != k_safari);
        assert_eq!(k_h2.tls_profile, "chrome136");
        assert_eq!(k_safari.tls_profile, "safari18");

        let c1 = get_or_build_http_client(&cfg_h2).unwrap();
        let c2 = get_or_build_http_client(&cfg_h1).unwrap();
        let c3 = get_or_build_http_client(&cfg_safari).unwrap();
        local_pool.insert(k_h2.clone(), c1);
        local_pool.insert(k_h1.clone(), c2);
        local_pool.insert(k_safari.clone(), c3);
        assert_eq!(local_pool.entries.len(), 3);
        assert!(local_pool.get(&k_h2).is_some());
        assert!(local_pool.get(&k_h1).is_some());
        assert!(local_pool.get(&k_safari).is_some());
    }

    #[tokio::test]
    async fn probe_http_detects_gzip_compressed_cloudflare_challenge() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let html = "<!doctype html><html><head><title>Just a moment...</title></head><body><div class=\"cf-turnstile\"></div></body></html>";
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(html.as_bytes()).unwrap();
        let compressed = gz.finish().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let compressed_srv = Arc::new(compressed);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let body = Arc::clone(&compressed_srv);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let method = req_line
                        .split_whitespace()
                        .next()
                        .unwrap_or("GET")
                        .to_string();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    drop(reader);

                    if method == "HEAD" {
                        let _ = sock
                            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let hdr = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let res = probe_http(
            &format!("http://127.0.0.1:{port}/protected"),
            &HashMap::new(),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(res.status_code, 403);
        assert!(res.is_html);
        assert!(
            res.challenge_detected
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains("cloudflare")),
            "expected gzip-compressed Cloudflare challenge to be detected, got: {:?}",
            res.challenge_detected
        );
    }

    #[test]
    fn stream_decompressor_handles_gzip_deflate_and_zstd() {
        use flate2::Compression;
        use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};

        let plain = b"AetherDL transparent stream decompression payload repeated! ".repeat(512);

        // 1. Gzip (multi-chunk streaming feed)
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&plain).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let mut dec = StreamDecompressor::new(ContentEncodingKind::Gzip).unwrap();
        let mut out = Vec::new();
        for ch in gz_bytes.chunks(37) {
            dec.push(ch, &mut out).unwrap();
        }
        dec.finish(&mut out).unwrap();
        assert_eq!(out, plain);

        // 2. Zlib deflate
        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(&plain).unwrap();
        let zl_bytes = zl.finish().unwrap();
        let mut dec = StreamDecompressor::new(ContentEncodingKind::Deflate).unwrap();
        out.clear();
        for ch in zl_bytes.chunks(41) {
            dec.push(ch, &mut out).unwrap();
        }
        dec.finish(&mut out).unwrap();
        assert_eq!(out, plain);

        // 3. Raw RFC 1951 deflate fallback
        let mut df = DeflateEncoder::new(Vec::new(), Compression::default());
        df.write_all(&plain).unwrap();
        let df_bytes = df.finish().unwrap();
        let mut dec = StreamDecompressor::new(ContentEncodingKind::Deflate).unwrap();
        out.clear();
        for ch in df_bytes.chunks(53) {
            dec.push(ch, &mut out).unwrap();
        }
        dec.finish(&mut out).unwrap();
        assert_eq!(out, plain);

        // 4. Zstd
        let zst_bytes = zstd::stream::encode_all(&plain[..], 1).unwrap();
        let mut dec = StreamDecompressor::new(ContentEncodingKind::Zstd).unwrap();
        out.clear();
        for ch in zst_bytes.chunks(47) {
            dec.push(ch, &mut out).unwrap();
        }
        dec.finish(&mut out).unwrap();
        assert_eq!(out, plain);

        // 5. Brotli streaming + bounded helper
        let mut br_bytes = Vec::new();
        {
            let mut bw = brotli::CompressorWriter::new(&mut br_bytes, 4096, 4, 22);
            bw.write_all(&plain).unwrap();
        }
        let mut dec = StreamDecompressor::new(ContentEncodingKind::Brotli).unwrap();
        out.clear();
        for ch in br_bytes.chunks(31) {
            dec.push(ch, &mut out).unwrap();
        }
        dec.finish(&mut out).unwrap();
        assert_eq!(out, plain);
        let bounded =
            decompress_bytes_bounded(&br_bytes, ContentEncodingKind::Brotli, plain.len() + 64);
        assert_eq!(bounded, plain);

        // 6. Raw RFC 1951 deflate fed 1 byte at a time (must replay ALL initial chunks!)
        let mut dec = StreamDecompressor::new(ContentEncodingKind::Deflate).unwrap();
        out.clear();
        for ch in df_bytes.chunks(1) {
            dec.push(ch, &mut out).unwrap();
        }
        dec.finish(&mut out).unwrap();
        assert_eq!(out, plain);

        // 7. Tiny raw RFC 1951 deflate payload whose fallback triggers in finish()
        let tiny = b"hi";
        let mut df_tiny = DeflateEncoder::new(Vec::new(), Compression::default());
        df_tiny.write_all(tiny).unwrap();
        let df_tiny_bytes = df_tiny.finish().unwrap();
        let mut dec = StreamDecompressor::new(ContentEncodingKind::Deflate).unwrap();
        out.clear();
        for ch in df_tiny_bytes.chunks(1) {
            dec.push(ch, &mut out).unwrap();
        }
        dec.finish(&mut out).unwrap();
        assert_eq!(out, tiny);
    }

    #[tokio::test]
    async fn dns_flight_cleanup_clears_in_flight_entries_after_resolution() {
        let missing_host = "definitely-nonexistent-dns-flight-cleanup-check.invalid";
        {
            let mut cache = dns_cache().lock();
            cache.entries.remove("localhost");
            cache.entries.remove(missing_host);
        }

        // Concurrent lookups for the same host share single-flight and clean up on completion
        let (r1, r2) = tokio::join!(
            resolve_host_ssrf_cached("localhost"),
            resolve_host_ssrf_cached("localhost"),
        );
        assert!(r1.is_ok() && r2.is_ok());

        // Negative lookup also cleans up in_flight
        let _ = resolve_host_ssrf_cached(missing_host).await;

        let cache = dns_cache().lock();
        assert!(
            !cache.in_flight.contains_key("localhost"),
            "in_flight map leaked 'localhost' entry after resolution"
        );
        assert!(
            !cache.in_flight.contains_key(missing_host),
            "in_flight map leaked negative-lookup entry after resolution"
        );
    }

    #[test]
    fn force_http1_emulation_strips_alps_protocols() {
        let emu_h2 = build_browser_emulation(Profile::Chrome136, Platform::Linux, false);
        let tls_h2 = emu_h2
            .tls_options
            .expect("Chrome136 should define tls_options");
        assert!(
            tls_h2.alps_protocols.is_some(),
            "HTTP/2 Chrome136 emulation should retain ALPS protocols"
        );

        let emu_h1 = build_browser_emulation(Profile::Chrome136, Platform::Linux, true);
        let tls_h1 = emu_h1
            .tls_options
            .expect("Chrome136 h1 should retain tls_options");
        assert!(
            tls_h1.alps_protocols.is_none(),
            "force_http1 MUST strip ALPS protocols so ALPN=http/1.1 never pairs with ALPS=h2"
        );
        assert!(!tls_h1.alps_use_new_codepoint);
    }

    #[test]
    fn custom_env_cert_store_includes_webpki_roots_and_caches_by_fingerprint() {
        use base64::Engine as _;

        assert!(
            webpki_root_certs::TLS_SERVER_ROOT_CERTS.len() > 50,
            "expected compiled-in WebPKI root certificates"
        );
        let dir = tempfile::tempdir().unwrap();
        let pem_path = dir.path().join("custom_ca.pem");
        let der = webpki_root_certs::TLS_SERVER_ROOT_CERTS[0].as_ref();
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        std::fs::write(&pem_path, pem).unwrap();

        let unique_fp = format!("unit-test-fp-{}", uuid::Uuid::new_v4().simple());
        assert!(
            cert_store_cache().lock().get(&unique_fp).is_none(),
            "fresh fingerprint must not be cached yet"
        );
        let store1 =
            load_or_cached_custom_env_cert_store(std::slice::from_ref(&pem_path), &unique_fp)
                .expect("valid PEM + WebPKI roots must construct CertStore");
        assert!(
            cert_store_cache().lock().get(&unique_fp).is_some(),
            "first load must populate CertStore cache"
        );

        // Remove the PEM file on disk so a second call can ONLY succeed by hitting the cache!
        std::fs::remove_file(&pem_path).unwrap();
        let store2 =
            load_or_cached_custom_env_cert_store(std::slice::from_ref(&pem_path), &unique_fp)
                .expect("cached fingerprint must return CertStore without re-reading disk");

        // Verify constructed CertStore builds a usable wreq::Client cleanly
        let _client = wreq::Client::builder()
            .tls_cert_store(store1)
            .build()
            .expect("wreq Client with WebPKI + custom CertStore must build");
        let _client2 = wreq::Client::builder()
            .tls_cert_store(store2)
            .build()
            .expect("cached CertStore must build");
    }

    #[tokio::test]
    async fn send_with_redirects_guarded_stream_preserves_content_encoding_header() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let plain = b"streaming-gzip-preserved-header-payload!".repeat(64);
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&plain).unwrap();
        let gz_bytes = Arc::new(gz.finish().unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let gz_srv = Arc::clone(&gz_bytes);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let body = Arc::clone(&gz_srv);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    drop(reader);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let cfg = HttpClientConfig {
            identity_encoding: true,
            ..Default::default()
        };
        let client = build_http_client(&cfg).unwrap();
        let rr = send_with_redirects_guarded(
            &client,
            Method::GET,
            &format!("http://127.0.0.1:{port}/file.bin"),
            &HashMap::new(),
            true,
            None,
            None,
            None,
        )
        .await
        .unwrap();

        assert_eq!(
            parse_content_encoding(rr.response.headers()),
            ContentEncodingKind::Gzip,
            "stream=true MUST preserve Content-Encoding header instead of silently auto-decompressing"
        );
        let raw_wire = rr.response.bytes().await.unwrap();
        let mut dec = StreamDecompressor::new(ContentEncodingKind::Gzip).unwrap();
        let mut out = Vec::new();
        dec.push(&raw_wire, &mut out).unwrap();
        dec.finish(&mut out).unwrap();
        assert_eq!(out, plain);
    }

    #[test]
    fn multi_layer_content_encoding_decodes_right_to_left_and_rejects_unknown() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write as _;

        let plain = b"AetherDL multi-layer gzip+br payload verification 0123456789!".repeat(40);
        // Apply gzip first, then brotli -> header is `Content-Encoding: gzip, br`
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&plain).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let mut br_bytes = Vec::new();
        {
            let mut bw = brotli::CompressorWriter::new(&mut br_bytes, 4096, 4, 22);
            bw.write_all(&gz_bytes).unwrap();
        }

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            http::header::CONTENT_ENCODING,
            http::HeaderValue::from_static("gzip, br"),
        );
        let mut dec = StreamDecompressor::from_headers(&hdrs).unwrap();
        assert!(dec.is_active());
        let mut out = Vec::new();
        for chunk in br_bytes.chunks(17) {
            dec.push(chunk, &mut out).unwrap();
        }
        dec.finish(&mut out).unwrap();
        assert_eq!(out, plain);

        // Unknown encoding token must fail closed (never silently corrupt downloaded file)
        let mut bad_hdrs = HeaderMap::new();
        bad_hdrs.insert(
            http::header::CONTENT_ENCODING,
            http::HeaderValue::from_static("gzip, x-mystery-codec"),
        );
        let err = StreamDecompressor::from_headers(&bad_hdrs)
            .err()
            .expect("unknown Content-Encoding must fail closed");
        assert!(err.to_string().contains("Unsupported Content-Encoding"));
    }

    #[test]
    fn stream_decompressor_aborts_decompression_bomb_past_ratio_limit() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write as _;

        // 2 MiB of zeros compresses to ~2 KiB (>1000x ratio)
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&zeros).unwrap();
        let bomb_wire = gz.finish().unwrap();
        assert!(bomb_wire.len() < 4096);

        let mut dec = StreamDecompressor::new(ContentEncodingKind::Gzip)
            .unwrap()
            .with_bomb_limits(512 * 1024, 100);
        let mut out = Vec::new();
        let mut hit_err = None;
        for chunk in bomb_wire.chunks(256) {
            if let Err(e) = dec.push(chunk, &mut out) {
                hit_err = Some(e);
                break;
            }
        }
        if hit_err.is_none() {
            hit_err = dec.finish(&mut out).err();
        }
        let err = hit_err.expect("decompression bomb MUST abort before completing");
        assert!(
            matches!(err, NetError::DecompressionBomb(_)),
            "expected typed NetError::DecompressionBomb, got: {err:?}"
        );
        assert!(err.is_permanent());
        assert!(
            err.to_string().contains("decompression bomb"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn stream_decompressor_bounded_sink_aborts_single_push_bomb_and_stacked_layers_mid_write() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write as _;

        // 1. Single-chunk 8 MiB gzip bomb fed all at once MUST abort mid-write at 256 KiB
        //    without allocating 8 MiB or writing partial bomb bytes to `out`!
        let zeros = vec![0u8; 8 * 1024 * 1024];
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&zeros).unwrap();
        let single_bomb = gz.finish().unwrap();

        let mut dec = StreamDecompressor::new(ContentEncodingKind::Gzip)
            .unwrap()
            .with_bomb_limits(256 * 1024, 20);
        let mut out = Vec::new();
        let err = dec
            .push(&single_bomb, &mut out)
            .expect_err("single-push gzip bomb MUST abort mid-write");
        assert!(
            matches!(err, NetError::DecompressionBomb(_)),
            "got: {err:?}"
        );
        assert!(
            out.is_empty(),
            "aborted single-push bomb must not append partial bytes to caller output"
        );

        // 2. Stacked 2-layer gzip bomb (`gzip, gzip`) fed in one push MUST abort mid-write!
        let mut gz2 = GzEncoder::new(Vec::new(), Compression::best());
        gz2.write_all(&single_bomb).unwrap();
        let double_bomb = gz2.finish().unwrap();

        let mut dec2 =
            StreamDecompressor::from_chain(&[ContentEncodingKind::Gzip, ContentEncodingKind::Gzip])
                .unwrap()
                .with_bomb_limits(256 * 1024, 20);
        let mut out2 = Vec::new();
        let err2 = dec2
            .push(&double_bomb, &mut out2)
            .and_then(|()| dec2.finish(&mut out2))
            .expect_err("stacked 2-layer gzip bomb MUST abort mid-write");
        assert!(
            matches!(err2, NetError::DecompressionBomb(_)),
            "got: {err2:?}"
        );
        assert!(out2.is_empty());

        // 3. Zlib bomb MUST NOT fall back to DeflateRaw when BoundedDecompressSink triggers!
        let mut zl = flate2::write::ZlibEncoder::new(Vec::new(), Compression::best());
        zl.write_all(&zeros).unwrap();
        let zl_bomb = zl.finish().unwrap();
        let mut dec_zl = StreamDecompressor::new(ContentEncodingKind::Deflate)
            .unwrap()
            .with_bomb_limits(256 * 1024, 20);
        let mut out_zl = Vec::new();
        let err_zl = dec_zl
            .push(&zl_bomb, &mut out_zl)
            .expect_err("zlib bomb must abort as DecompressionBomb without raw fallback");
        assert!(
            matches!(err_zl, NetError::DecompressionBomb(_)),
            "got: {err_zl:?}"
        );
        assert!(out_zl.is_empty());
    }

    #[test]
    fn stream_decompressor_zstd_finish_rejects_truncated_frame() {
        let plain = b"AetherDL truncated zstd frame integrity test payload 0123456789!".repeat(64);
        let full_zst = zstd::stream::encode_all(&plain[..], 3).unwrap();
        assert!(full_zst.len() > 20);
        // Truncate midway through the compressed zstd frame (missing frame footer / blocks)
        let truncated = &full_zst[..full_zst.len() / 2];

        let mut dec = StreamDecompressor::new(ContentEncodingKind::Zstd).unwrap();
        let mut out = Vec::new();
        let _ = dec.push(truncated, &mut out);
        let err = dec
            .finish(&mut out)
            .expect_err("truncated zstd frame MUST fail in StreamDecompressor::finish()");
        assert!(
            err.to_string().contains("Zstd stream finish error"),
            "unexpected truncated zstd error: {err}"
        );
    }

    #[test]
    fn parse_content_disposition_strips_bidi_rlo_and_rejects_dot_fallback() {
        // Unicode Bidi RLO/LRI/RLM spoofing MUST be stripped across all 3 branches
        assert_eq!(
            parse_content_disposition("attachment; filename=\"invoice\u{202E}fdp.exe\"").as_deref(),
            Some("invoicefdp.exe")
        );
        assert_eq!(
            parse_content_disposition("attachment; filename*=UTF-8''%E2%80%AEreport.pdf")
                .as_deref(),
            Some("report.pdf")
        );
        assert_eq!(
            parse_content_disposition("inline; filename=evil\u{2066}x\u{2069}.zip").as_deref(),
            Some("evilx.zip")
        );
        // Dot/empty/only-bidi values falling back to "download" MUST return None consistently
        assert_eq!(
            parse_content_disposition(r#"attachment; filename=" . ""#),
            None
        );
        assert_eq!(parse_content_disposition("attachment; filename= . "), None);
        assert_eq!(
            parse_content_disposition("attachment; filename*=UTF-8''%20.%20"),
            None
        );
        assert_eq!(
            parse_content_disposition("attachment; filename=\"\u{202E}\""),
            None
        );
        // Literal "download" filename is still preserved
        assert_eq!(
            parse_content_disposition(r#"attachment; filename="download""#).as_deref(),
            Some("download")
        );
    }

    #[test]
    fn managed_cookie_jar_parses_expires_caps_at_256_and_preserves_host_only() {
        let mut jar = ManagedCookieJar::new();
        // Set a valid host-only cookie (no Domain attribute)
        jar.absorb_set_cookie("hostonly=1; Path=/", "https://a.example.com/dl");
        assert_eq!(
            jar.cookie_header_for_url("https://a.example.com/next"),
            "hostonly=1"
        );
        assert_eq!(
            jar.cookie_header_for_url("https://b.example.com/next"),
            "",
            "host-only cookie must never leak to sibling subdomain"
        );

        // Past Expires (RFC 1123 & Netscape hyphenated format) deletes existing cookie
        jar.absorb_set_cookie(
            "hostonly=gone; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "https://a.example.com/dl",
        );
        assert_eq!(jar.cookie_header_for_url("https://a.example.com/next"), "");

        jar.absorb_set_cookie("c2=alive; Path=/", "https://a.example.com/dl");
        jar.absorb_set_cookie(
            "c2=gone; Path=/; Expires=Thu, 01-Jan-1970 00:00:00 GMT",
            "https://a.example.com/dl",
        );
        assert_eq!(jar.cookie_header_for_url("https://a.example.com/next"), "");

        // Future Expires preserves cookie; Max-Age takes precedence over past Expires
        jar.absorb_set_cookie(
            "future=ok; Path=/; Expires=Wed, 01 Jan 2099 00:00:00 GMT",
            "https://a.example.com/dl",
        );
        jar.absorb_set_cookie(
            "ma_wins=yes; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=3600",
            "https://a.example.com/dl",
        );
        let hdr = jar.cookie_header_for_url("https://a.example.com/next");
        assert!(hdr.contains("future=ok"), "got: {hdr}");
        assert!(hdr.contains("ma_wins=yes"), "got: {hdr}");

        // Cap jar at 256 cookies
        for i in 0..300 {
            jar.absorb_set_cookie(&format!("k{i}=v{i}; Path=/"), "https://a.example.com/dl");
        }
        assert!(jar.cookies.len() <= MAX_MANAGED_COOKIES);
    }

    #[tokio::test]
    async fn shared_pooled_http1_client_opens_parallel_independent_sockets() {
        use std::collections::HashSet;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peers = Arc::new(Mutex::new(HashSet::<SocketAddr>::new()));
        let peers_srv = Arc::clone(&peers);
        let barrier = Arc::new(tokio::sync::Barrier::new(6));

        tokio::spawn(async move {
            while let Ok((mut sock, peer)) = listener.accept().await {
                peers_srv.lock().insert(peer);
                let b = Arc::clone(&barrier);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), b.wait()).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await;
                });
            }
        });

        let mut cfg =
            HttpClientConfig::for_target(&format!("http://127.0.0.1:{port}/p"), None, None);
        cfg.force_http1 = true;
        cfg.pool_max_idle_per_host = 32;
        let shared = get_or_build_http_client(&cfg).unwrap();

        let mut tasks = Vec::new();
        for i in 0..6 {
            let c = shared.clone();
            let u = format!("http://127.0.0.1:{port}/p{i}");
            tasks.push(tokio::spawn(async move {
                let r = c.get(&u).send().await.unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                r.bytes().await.unwrap()
            }));
        }
        for t in tasks {
            assert_eq!(&t.await.unwrap()[..], b"OK");
        }
        assert!(
            peers.lock().len() >= 6,
            "shared pooled force_http1 client MUST open 6 concurrent independent TCP sockets, saw {}",
            peers.lock().len()
        );
    }

    #[tokio::test]
    async fn cross_origin_redirect_downgrades_referer_and_strips_api_headers_and_preserves_host_only_jar()
     {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = listener_b.local_addr().unwrap().port();
        let captured_b: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_b_srv = Arc::clone(&captured_b);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener_b.accept().await {
                let cap = Arc::clone(&cap_b_srv);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut line = String::new();
                    let _ = reader.read_line(&mut line).await;
                    let mut hdrs = HashMap::new();
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    drop(reader);
                    cap.lock().push(hdrs);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nSet-Cookie: host_tok=abc; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await;
                });
            }
        });

        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_a = listener_a.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener_a.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut line = String::new();
                    let _ = reader.read_line(&mut line).await;
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    drop(reader);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = get_or_build_http_client(&HttpClientConfig::default()).unwrap();

        // 1. HTTP cross-origin redirect: Referer downgraded to origin-only, X-Api-Key & X-Auth-Token stripped!
        let mut h1 = HashMap::new();
        h1.insert(
            "Referer".into(),
            format!("http://127.0.0.1:{port_a}/private/page?token=secret"),
        );
        h1.insert("X-Api-Key".into(), "secret-api-key".into());
        h1.insert("X-Auth-Token".into(), "secret-auth-tok".into());
        let rr1 = send_with_redirects(
            &client,
            Method::GET,
            &format!("http://127.0.0.1:{port_a}/go"),
            &h1,
            true,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            rr1.resolved_cookie_jar
                .cookie_header_for_url(&format!("http://127.0.0.1:{port_b}/other")),
            "host_tok=abc"
        );
        assert_eq!(
            rr1.resolved_cookie_jar
                .cookie_header_for_url("http://other.example.com/other"),
            ""
        );

        // 2. HTTPS Referer redirected to plaintext HTTP: Referer dropped completely!
        let mut h2 = HashMap::new();
        h2.insert("Referer".into(), "https://vault.example/secret/key".into());
        let _rr2 = send_with_redirects(
            &client,
            Method::GET,
            &format!("http://127.0.0.1:{port_a}/go2"),
            &h2,
            true,
            None,
            None,
        )
        .await
        .unwrap();

        let caps = captured_b.lock();
        assert_eq!(caps.len(), 2);
        assert_eq!(
            caps[0].get("referer").map(String::as_str),
            Some(format!("http://127.0.0.1:{port_a}/").as_str()),
            "cross-origin Referer must be downgraded to origin-only"
        );
        assert!(!caps[0].contains_key("x-api-key"));
        assert!(!caps[0].contains_key("x-auth-token"));
        assert!(
            !caps[1].contains_key("referer"),
            "HTTPS Referer must be dropped on downgrade to plaintext HTTP, got {:?}",
            caps[1].get("referer")
        );
    }

    #[tokio::test]
    async fn extract_probe_disables_range_and_length_when_content_encoding_present() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Encoding: gzip\r\n",
                        "Content-Length: 1234\r\n",
                        "Accept-Ranges: bytes\r\n",
                        "Content-Type: application/octet-stream\r\n",
                        "Connection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let url = format!("http://127.0.0.1:{port}/encoded.bin");
        let client = get_or_build_http_client(&HttpClientConfig::default()).unwrap();
        let probe = probe_http_with_client(&client, &url, &HashMap::new(), None, false)
            .await
            .expect("probe must succeed");
        assert_eq!(
            probe.content_length, 0,
            "Content-Encoding response must report content_length == 0 (wire length != decoded length)"
        );
        assert!(
            !probe.supports_range,
            "Content-Encoding response must disable multi-chunk range support"
        );
    }

    #[test]
    fn bounded_tls_session_store_enforces_outer_key_cap_per_key_cap_lru_and_empty_prune() {
        let mut store = BoundedSessionStore::<String, u32>::new(2, 2);
        store.put("a".into(), 1);
        store.put("a".into(), 2);
        // Per-key cap = 2 drops oldest entry (1)
        store.put("a".into(), 3);
        assert_eq!(store.key_len(), 1);

        // Insert "b" -> capacity 2 reached
        store.put("b".into(), 10);
        assert_eq!(store.key_len(), 2);

        // Touch "a" via single-use pop so "b" becomes LRU, then insert "c" -> evicts "b"
        assert_eq!(store.pop_if(&"a".into(), |_| true), Some(2));
        store.put("c".into(), 20);
        assert_eq!(store.key_len(), 2);
        assert_eq!(store.pop_if(&"b".into(), |_| true), None);
        assert_eq!(store.pop_if(&"c".into(), |_| true), Some(20));
        // Emptying "c" prunes its key slot
        assert_eq!(store.key_len(), 1);
        assert_eq!(store.pop_if(&"a".into(), |_| true), Some(3));
        assert_eq!(store.key_len(), 0);
    }

    #[tokio::test]
    async fn env_proxy_ssrf_resolver_allows_only_configured_proxy_host_and_blocks_internal_targets()
    {
        let mut allowed = HashSet::new();
        allowed.insert("10.0.0.2".to_string());

        // Explicit LAN proxy host (10.0.0.2) is permitted when listed in ambient proxy allowlist
        let addrs = resolve_host_with_env_proxy_allowlist("10.0.0.2", &allowed)
            .await
            .expect("explicitly configured env proxy host must resolve");
        assert_eq!(addrs[0].ip().to_string(), "10.0.0.2");

        // Any other RFC1918 / link-local target host (e.g. AWS metadata 169.254.169.254 or 10.0.0.9)
        // MUST remain strictly SSRF-blocked!
        let err_lan = resolve_host_with_env_proxy_allowlist("10.0.0.9", &allowed)
            .await
            .expect_err("non-proxy internal target must remain SSRF-blocked");
        assert_eq!(err_lan.kind(), std::io::ErrorKind::PermissionDenied);

        let err_meta = resolve_host_with_env_proxy_allowlist("169.254.169.254", &allowed)
            .await
            .expect_err("link-local metadata IP must remain SSRF-blocked");
        assert_eq!(err_meta.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn raw_deflate_first_chunk_larger_than_probe_cap_falls_back_cleanly() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        // Build raw-deflate payload whose compressed size strictly exceeds MAX_DEFLATE_PROBE_BUF (64 KiB)
        // by compressing 96 KiB of pseudo-random incompressible bytes.
        let mut plain = Vec::with_capacity(96 * 1024);
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..(96 * 1024) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            plain.push((x & 0xff) as u8);
        }
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&plain).unwrap();
        let raw_deflate = enc.finish().unwrap();
        assert!(
            raw_deflate.len() > MAX_DEFLATE_PROBE_BUF,
            "compressed raw-deflate chunk must exceed MAX_DEFLATE_PROBE_BUF (got {})",
            raw_deflate.len()
        );

        let mut dec = StreamDecompressor::new(ContentEncodingKind::Deflate).unwrap();
        let mut out = Vec::new();
        dec.push(&raw_deflate, &mut out).unwrap();
        dec.finish(&mut out).unwrap();
        assert_eq!(out, plain);

        // Split case 1: 1-byte first chunk + >64 KiB second chunk (crosses probe cap on chunk 2)
        let mut dec_split = StreamDecompressor::new(ContentEncodingKind::Deflate).unwrap();
        let mut out_split = Vec::new();
        dec_split.push(&raw_deflate[..1], &mut out_split).unwrap();
        dec_split.push(&raw_deflate[1..], &mut out_split).unwrap();
        dec_split.finish(&mut out_split).unwrap();
        assert_eq!(out_split, plain);

        // Split case 2: Raw deflate stored block whose first 2 bytes accidentally match a valid
        // RFC 1950 zlib header (`0x08 0x1d` -> cm=8, cinfo=0, 0x081d % 31 == 0) split across
        // an initial buffered chunk + >64 KiB crossing chunk!
        let mut crafted_raw = Vec::new();
        let mut enc2 = DeflateEncoder::new(Vec::new(), Compression::none());
        enc2.write_all(&plain).unwrap();
        let raw_stored = enc2.finish().unwrap();
        crafted_raw.extend_from_slice(&raw_stored);
        let mut dec_cross = StreamDecompressor::new(ContentEncodingKind::Deflate).unwrap();
        let mut out_cross = Vec::new();
        dec_cross.push(&crafted_raw[..4], &mut out_cross).unwrap();
        dec_cross.push(&crafted_raw[4..], &mut out_cross).unwrap();
        dec_cross.finish(&mut out_cross).unwrap();
        assert_eq!(out_cross, plain);
    }

    #[test]
    fn prepare_request_headers_strips_https_referer_on_http_target() {
        let mut hdrs = HashMap::new();
        hdrs.insert(
            "Referer".to_string(),
            "https://vault.example/private/file?tok=1".to_string(),
        );
        let jar = ManagedCookieJar::new();
        let built_http = prepare_request_headers(
            &Method::GET,
            "http://cdn.example/dl.bin",
            &hdrs,
            false,
            &jar,
        );
        assert!(
            !built_http.contains_key(http::header::REFERER),
            "HTTPS Referer must be stripped on plaintext HTTP target"
        );

        let built_https = prepare_request_headers(
            &Method::GET,
            "https://cdn.example/dl.bin",
            &hdrs,
            false,
            &jar,
        );
        assert_eq!(
            built_https
                .get(http::header::REFERER)
                .and_then(|v| v.to_str().ok()),
            Some("https://vault.example/private/file?tok=1")
        );
    }

    #[test]
    fn managed_cookie_jar_uses_rfc_default_path_and_longest_path_multi_cookie_order() {
        let mut jar = ManagedCookieJar::new();
        // Missing Path attribute defaults to request directory `/dir`, NOT `/`
        jar.absorb_set_cookie("tok=dir_only", "https://files.example.com/dir/page.html");
        assert_eq!(
            jar.cookie_header_for_url("https://files.example.com/dir/file.bin"),
            "tok=dir_only"
        );
        assert_eq!(
            jar.cookie_header_for_url("https://files.example.com/other/file.bin"),
            ""
        );

        // Same-name cookies on distinct paths are both emitted, longest path first
        jar.absorb_set_cookie("sid=root; Path=/", "https://files.example.com/");
        jar.absorb_set_cookie("sid=sub; Path=/dir", "https://files.example.com/dir/a");
        assert_eq!(
            jar.cookie_header_for_url("https://files.example.com/dir/file.bin"),
            "tok=dir_only; sid=sub; sid=root"
        );
    }
}
