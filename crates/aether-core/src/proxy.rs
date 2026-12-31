// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Unified Proxy Pool, IP Rotation, Tor Stream Isolation, Dual-Stack IPv4/IPv6 Failover,
//! Local VPN/Proxy Auto-Discovery (with RFC 1928 SOCKS5 verification), and an async
//! SSRF-hardened `LocalSocksHttpRelay` for tools/browsers needing HTTP CONNECT over SOCKS5h.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow};
use parking_lot::RwLock;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use crate::database::Database;
use crate::models::{
    AppSettings, ProxyEntry, ProxySummary, ProxyUiStatus, RouteSpec, new_short_id,
    sanitize_route_label, unix_now_f64,
};
use crate::quotas::{QuotaTracker, host_key_from_url, is_ip_scoped_quota_host};
use crate::security::{
    constant_time_eq, is_internal_host, is_loopback_host, is_loopback_url, redact_proxy_secrets,
};

pub const DUAL_STACK_DIRECT_IDS: &[&str] = &["direct", "direct_ipv4", "direct_ipv6"];
const QUARANTINE_STEPS_SECS: &[f64] = &[120.0, 300.0, 900.0];

/// Exact Debrid CDN domains eligible for `proxy_bypass_debrid` (strict exact or dot-suffix only).
pub const DEBRID_CDN_DOMAINS: &[&str] = &[
    "real-debrid.com",
    "rdeb.io",
    "alldebrid.com",
    "debrid.it",
    "torbox.app",
    "tb-cdn.st",
    "debrid-link.com",
    "debrid.link",
    "premiumize.me",
    "energycdn.com",
];

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct NoHealthyProxyError(pub String);

pub fn is_debrid_cdn_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    DEBRID_CDN_DOMAINS
        .iter()
        .any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

pub fn base_proxy_id(route_id: &str) -> &str {
    route_id.split('#').next().unwrap_or(route_id)
}

/// Normalize a proxy URL (upgrading `socks5://` -> `socks5h://` so DNS never leaks locally).
pub fn normalize_proxy_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let mut parsed = Url::parse(&with_scheme).ok()?;
    let scheme = match parsed.scheme().to_ascii_lowercase().as_str() {
        "http" => "http",
        "https" => "https",
        "socks5" | "socks5h" => "socks5h",
        "socks4" | "socks4a" => "socks4a",
        _ => return None,
    };
    parsed.host_str()?;
    let port = parsed.port_or_known_default()?;
    if port == 0 {
        return None;
    }
    let _ = parsed.set_scheme(scheme);
    Some(parsed.to_string())
}

/// Parse a user-entered proxy line supporting:
/// - `scheme://[user[:pass]@]host:port[#Label]` (including passwords with `@`, `#`, `:digits:`)
/// - `host:port`
/// - `host:port:user:pass`
pub fn parse_proxy_line(raw_line: &str) -> Option<ProxyEntry> {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    // Separate trailing `#Label` ONLY when preceded by whitespace or after host:port
    let (body, label) = split_proxy_fragment_label(line);

    let (scheme, host, port, username, password) = if body.contains("://") {
        parse_scheme_proxy_url(body)?
    } else {
        // `host:port` or `host:port:user:pass` (with optional IPv6 `[::1]:port`)
        if body.starts_with('[') {
            let end = body.find(']')?;
            let h = body[1..end].to_string();
            let rest = body[end + 1..].strip_prefix(':')?;
            let mut parts = rest.splitn(3, ':');
            let p: u16 = parts.next()?.parse().ok()?;
            let u = parts.next().unwrap_or("").to_string();
            let pw = parts.next().unwrap_or("").to_string();
            ("http".to_string(), h, p, u, pw)
        } else {
            let parts: Vec<&str> = body.splitn(4, ':').collect();
            match parts.len() {
                2 => {
                    let p: u16 = parts[1].parse().ok()?;
                    (
                        "http".to_string(),
                        parts[0].to_string(),
                        p,
                        String::new(),
                        String::new(),
                    )
                }
                4 => {
                    let p: u16 = parts[1].parse().ok()?;
                    (
                        "http".to_string(),
                        parts[0].to_string(),
                        p,
                        parts[2].to_string(),
                        parts[3].to_string(),
                    )
                }
                _ => return None,
            }
        }
    };

    if host.is_empty()
        || port == 0
        || host.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '/' | '\\' | '@')
        })
    {
        return None;
    }
    let norm_scheme = match scheme.to_ascii_lowercase().as_str() {
        "http" => "http",
        "https" => "https",
        "socks5" | "socks5h" => "socks5h",
        "socks4" | "socks4a" => "socks4a",
        _ => return None,
    };
    let tor_isolate =
        norm_scheme == "socks5h" && is_loopback_host(&host) && matches!(port, 9050 | 9150);

    Some(ProxyEntry {
        id: new_short_id(),
        label: sanitize_route_label(label),
        scheme: norm_scheme.into(),
        host,
        port,
        username,
        password,
        enabled: true,
        tor_isolate,
        priority: 0,
        last_ip: String::new(),
        last_latency_ms: None,
        last_ok_at: 0.0,
        last_error: String::new(),
        created_at: unix_now_f64(),
    })
}

fn split_proxy_fragment_label(line: &str) -> (&str, &str) {
    if line.contains("://") {
        // URL-style proxy line: only split on `#` after the authority's `@` (preserving `#` in
        // passwords) or on whitespace-preceded ` #Label` (preserving `@` inside labels).
        let first_ws = line.find(char::is_whitespace);
        let url_part = first_ws.map(|i| &line[..i]).unwrap_or(line);
        let after_at = url_part.rfind('@').map(|i| i + 1).unwrap_or(0);
        if let Some(rel_hash) = url_part[after_at..].find('#') {
            let idx = after_at + rel_hash;
            return (line[..idx].trim(), line[idx + 1..].trim());
        }
        if let Some(ws_idx) = first_ws {
            let tail = &line[ws_idx..];
            let trimmed_tail = tail.trim_start();
            if let Some(label) = trimmed_tail.strip_prefix('#') {
                return (line[..ws_idx].trim(), label.trim());
            }
        }
        (line, "")
    } else {
        // Non-URL line (`host:port` / `host:port:user:pass`): ONLY treat `#Label` as a label
        // delimiter when preceded by whitespace so passwords containing `#` (e.g. `my#secret`)
        // are never split into UI labels or logs.
        for (idx, ch) in line.char_indices() {
            if ch == '#'
                && idx > 0
                && line[..idx]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_whitespace)
            {
                return (line[..idx].trim(), line[idx + 1..].trim());
            }
        }
        (line, "")
    }
}

fn parse_scheme_proxy_url(raw: &str) -> Option<(String, String, u16, String, String)> {
    let (scheme, rest) = raw.split_once("://")?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let (creds, hostport) = match authority.rfind('@') {
        Some(idx) => (Some(&authority[..idx]), &authority[idx + 1..]),
        None => (None, authority),
    };
    let (host, port) = if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        let h = &hostport[1..end];
        let p: u16 = hostport[end + 1..].strip_prefix(':')?.parse().ok()?;
        (h.to_string(), p)
    } else {
        let (h, p_str) = hostport.rsplit_once(':')?;
        let p: u16 = p_str.parse().ok()?;
        (h.to_string(), p)
    };
    let (user, pass) = if let Some(c) = creds {
        match c.split_once(':') {
            Some((u, p)) => (
                percent_decode_str(u).decode_utf8_lossy().into_owned(),
                percent_decode_str(p).decode_utf8_lossy().into_owned(),
            ),
            None => (
                percent_decode_str(c).decode_utf8_lossy().into_owned(),
                String::new(),
            ),
        }
    } else {
        (String::new(), String::new())
    };
    Some((scheme.to_string(), host, port, user, pass))
}

fn build_entry_proxy_parts(
    entry: &ProxyEntry,
    session_token: Option<&str>,
) -> (String, String, String, String) {
    let tok = session_token.unwrap_or("");
    let mut user = entry.username.clone();
    let mut pass = entry.password.clone();
    let mut host = entry.host.clone();

    if !tok.is_empty() {
        if entry.tor_isolate && user.is_empty() && pass.is_empty() {
            user = format!("aether-{tok}");
            pass = tok.to_string();
        } else {
            user = user.replace("{session}", tok);
            pass = pass.replace("{session}", tok);
        }
        host = host.replace("{session}", tok);
    }

    let host_fmt = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let url = if !user.is_empty() || !pass.is_empty() {
        let enc_u = utf8_percent_encode(&user, NON_ALPHANUMERIC).to_string();
        let enc_p = utf8_percent_encode(&pass, NON_ALPHANUMERIC).to_string();
        format!(
            "{}://{}:{}@{}:{}",
            entry.scheme, enc_u, enc_p, host_fmt, entry.port
        )
    } else {
        format!("{}://{}:{}", entry.scheme, host_fmt, entry.port)
    };
    (url, host, user, pass)
}

/// Build the concrete proxy URL for a `ProxyEntry`, applying Tor `IsolateSOCKSAuth` or `{session}` rotation.
pub fn build_entry_proxy_url(
    entry: &ProxyEntry,
    session_token: Option<&str>,
) -> (String, String, String) {
    let (url, _host, user, pass) = build_entry_proxy_parts(entry, session_token);
    (url, user, pass)
}

/// Preset factory matching all 6 one-click presets from AetherDL Settings.
pub fn preset_proxy(preset_id: &str) -> Option<ProxyEntry> {
    let (label, scheme, host, port, tor) = match preset_id {
        "tor_local" => ("Local Tor (9050)", "socks5h", "127.0.0.1", 9050, true),
        "socks5_local" => ("Local SOCKS5 (1080)", "socks5h", "127.0.0.1", 1080, false),
        "mullvad_wg" => (
            "Mullvad WireGuard SOCKS5",
            "socks5h",
            "10.64.0.1",
            1080,
            false,
        ),
        "clash_local" => ("Clash Mixed Proxy (7890)", "http", "127.0.0.1", 7890, false),
        "v2ray_local" => (
            "v2rayN SOCKS5 (10808)",
            "socks5h",
            "127.0.0.1",
            10808,
            false,
        ),
        "warp_local" => (
            "Cloudflare WARP (40000)",
            "socks5h",
            "127.0.0.1",
            40000,
            false,
        ),
        _ => return None,
    };
    Some(ProxyEntry {
        id: new_short_id(),
        label: label.into(),
        scheme: scheme.into(),
        host: host.into(),
        port,
        username: String::new(),
        password: String::new(),
        enabled: true,
        tor_isolate: tor,
        priority: 0,
        last_ip: String::new(),
        last_latency_ms: None,
        last_ok_at: 0.0,
        last_error: String::new(),
        created_at: unix_now_f64(),
    })
}

/// Perform an RFC 1928 SOCKS5 greeting handshake to distinguish true SOCKS5 proxies from plain HTTP ports.
pub async fn probe_socks5_handshake(host: &str, port: u16, timeout: Duration) -> bool {
    let Ok(Ok(mut stream)) = tokio::time::timeout(timeout, TcpStream::connect((host, port))).await
    else {
        return false;
    };
    // VER=5, NMETHODS=2, NO_AUTH(0x00), USER_PASS(0x02)
    if tokio::time::timeout(timeout, stream.write_all(&[0x05, 0x02, 0x00, 0x02]))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        return false;
    }
    let mut resp = [0u8; 2];
    match tokio::time::timeout(timeout, stream.read_exact(&mut resp)).await {
        Ok(Ok(_)) => resp[0] == 0x05 && matches!(resp[1], 0x00 | 0x02),
        _ => false,
    }
}

/// Probe a local HTTP proxy port with a real HTTP request and validate an `HTTP/1.` response
/// prefix so non-HTTP TCP listeners and pure SOCKS5 servers are rejected.
pub async fn probe_http_proxy_port(host: &str, port: u16, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect((host, port)).await.ok()?;
        stream
            .write_all(b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut prefix = [0u8; 7];
        let mut filled = 0usize;
        while filled < prefix.len() {
            let n = stream.read(&mut prefix[filled..]).await.ok()?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Some(filled == 7 && &prefix == b"HTTP/1.")
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

/// Detect whether the machine has a globally routable IPv6 address available for dual-stack failover.
pub fn detect_dual_stack_available() -> bool {
    let Ok(sock) = std::net::UdpSocket::bind("[::]:0") else {
        return false;
    };
    // Non-sending UDP connect queries OS routing table for a global IPv6 route
    if sock.connect("[2606:4700:4700::1111]:443").is_err() {
        return false;
    }
    match sock.local_addr() {
        Ok(SocketAddr::V6(v6)) => {
            let ip = *v6.ip();
            !ip.is_loopback() && !ip.is_unspecified() && (ip.segments()[0] & 0xffc0) != 0xfe80
        }
        _ => false,
    }
}

fn proxy_extra_secrets(p: &ProxyEntry) -> Vec<String> {
    if p.password.is_empty() {
        Vec::new()
    } else {
        vec![p.password.clone()]
    }
}

#[derive(Default)]
struct QuarantineState {
    strikes: u32,
    until: f64,
}

pub struct ProxyManager {
    db: Arc<Database>,
    proxies: RwLock<Vec<ProxyEntry>>,
    quarantine: RwLock<HashMap<String, QuarantineState>>,
    lru_used: RwLock<HashMap<String, f64>>,
    rr_cursor: AtomicU64,
    generation: AtomicU64,
    dual_stack_ok: AtomicBool,
}

impl ProxyManager {
    pub fn new(db: Arc<Database>) -> Self {
        let initial = db.load_proxies().unwrap_or_default();
        let dual_stack = detect_dual_stack_available();
        Self {
            db,
            proxies: RwLock::new(initial),
            quarantine: RwLock::new(HashMap::new()),
            lru_used: RwLock::new(HashMap::new()),
            rr_cursor: AtomicU64::new(0),
            generation: AtomicU64::new(1),
            dual_stack_ok: AtomicBool::new(dual_stack),
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Refresh the cached dual-stack IPv4+IPv6 availability flag (e.g., after VPN / IP reconnect).
    pub fn refresh_dual_stack(&self) -> bool {
        let available = detect_dual_stack_available();
        self.dual_stack_ok.store(available, Ordering::Relaxed);
        available
    }

    /// Override the cached dual-stack IPv4+IPv6 availability flag (primarily for tests).
    #[doc(hidden)]
    pub fn set_dual_stack_available(&self, available: bool) {
        self.dual_stack_ok.store(available, Ordering::Relaxed);
    }

    fn bump_gen(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
    }

    pub fn list_entries(&self) -> Vec<ProxyEntry> {
        self.proxies.read().clone()
    }

    pub fn get_ui_list(&self) -> Vec<ProxyUiStatus> {
        let now = unix_now_f64();
        let list = self.proxies.read();
        let q = self.quarantine.read();
        list.iter()
            .map(|p| {
                let q_until = q.get(&p.id).map(|s| s.until).unwrap_or(0.0);
                let quarantined = q_until > now;
                let healthy = p.enabled && !quarantined;
                let extra = proxy_extra_secrets(p);
                ProxyUiStatus {
                    id: p.id.clone(),
                    label: p.display_label(),
                    scheme: p.scheme.clone(),
                    host: p.host.clone(),
                    port: p.port,
                    has_auth: p.has_auth(),
                    enabled: p.enabled,
                    tor_isolate: p.tor_isolate,
                    rotating: p.is_rotating(),
                    priority: p.priority,
                    redacted_url: p.redacted_url(),
                    last_ip: p.last_ip.clone(),
                    last_latency_ms: p.last_latency_ms,
                    last_ok_at: p.last_ok_at,
                    last_error: redact_proxy_secrets(&p.last_error, &extra),
                    created_at: p.created_at,
                    quarantined,
                    quarantined_until: q_until,
                    quarantine_remaining: (q_until - now).max(0.0),
                    healthy,
                    auto_discovered: p.is_auto_discovered(),
                }
            })
            .collect()
    }

    pub fn get_summary(&self, settings: &AppSettings) -> ProxySummary {
        let ui = self.get_ui_list();
        ProxySummary {
            mode: settings.proxy_mode.clone(),
            total_proxies: ui.len(),
            enabled_proxies: ui.iter().filter(|p| p.enabled).count(),
            healthy_proxies: ui.iter().filter(|p| p.healthy).count(),
            quarantined_proxies: ui.iter().filter(|p| p.quarantined).count(),
            auto_discovered_proxies: ui.iter().filter(|p| p.auto_discovered).count(),
            dual_stack_available: self.dual_stack_ok.load(Ordering::Relaxed),
            dual_stack_failover: settings.dual_stack_failover,
            auto_discover_local_proxies: settings.auto_discover_local_proxies,
        }
    }

    pub fn add_proxies_from_text(&self, text: &str) -> Result<Vec<ProxyEntry>> {
        let mut added = Vec::new();
        for line in text.lines() {
            if let Some(entry) = parse_proxy_line(line)
                && self.add_or_skip_duplicate(entry.clone())?
            {
                added.push(entry);
            }
        }
        if !added.is_empty() {
            self.bump_gen();
        }
        Ok(added)
    }

    pub fn add_preset(&self, preset_id: &str) -> Result<Option<ProxyEntry>> {
        let Some(entry) = preset_proxy(preset_id) else {
            return Ok(None);
        };
        if self.add_or_skip_duplicate(entry.clone())? {
            self.bump_gen();
            Ok(Some(entry))
        } else {
            Ok(None)
        }
    }

    fn add_or_skip_duplicate(&self, entry: ProxyEntry) -> Result<bool> {
        let mut list = self.proxies.write();
        let dup = list.iter().any(|p| {
            p.scheme == entry.scheme
                && p.host.eq_ignore_ascii_case(&entry.host)
                && p.port == entry.port
                && p.username == entry.username
        });
        if dup {
            return Ok(false);
        }
        if let Some(existing) = list.iter_mut().find(|p| p.id == entry.id) {
            if existing.scheme == entry.scheme && existing.tor_isolate == entry.tor_isolate {
                return Ok(false);
            }
            let mut updated = existing.clone();
            updated.scheme = entry.scheme;
            updated.tor_isolate = entry.tor_isolate;
            self.db.upsert_proxy(&updated)?;
            *existing = updated;
            return Ok(true);
        }
        self.db.upsert_proxy(&entry)?;
        list.push(entry);
        Ok(true)
    }

    pub fn toggle_proxy(&self, id: &str, enabled: bool) -> Result<()> {
        let mut list = self.proxies.write();
        if let Some(p) = list.iter_mut().find(|x| x.id == id) {
            p.enabled = enabled;
            if enabled {
                self.quarantine.write().remove(id);
            }
            self.db.upsert_proxy(p)?;
            self.bump_gen();
        }
        Ok(())
    }

    pub fn remove_proxy(&self, id: &str) -> Result<()> {
        {
            let mut list = self.proxies.write();
            list.retain(|x| x.id != id);
        }
        self.quarantine.write().remove(id);
        self.db.delete_proxy(id)?;
        let _ = self.db.clear_route_cooldowns(id);
        self.bump_gen();
        Ok(())
    }

    pub fn clear_all(&self) -> Result<()> {
        self.proxies.write().clear();
        self.quarantine.write().clear();
        self.db.clear_proxies()?;
        self.bump_gen();
        Ok(())
    }

    pub fn update_health(
        &self,
        id: &str,
        ip: Option<String>,
        latency_ms: Option<u32>,
        error: Option<String>,
    ) {
        let now = unix_now_f64();
        let mut list = self.proxies.write();
        if let Some(p) = list.iter_mut().find(|x| x.id == id) {
            if let Some(err) = error {
                let extra = proxy_extra_secrets(p);
                p.last_error = redact_proxy_secrets(&err, &extra);
                p.last_latency_ms = None;
                self.mark_proxy_failure_inner(id);
            } else {
                p.last_error.clear();
                if let Some(ip_str) = ip {
                    p.last_ip = ip_str;
                }
                p.last_latency_ms = latency_ms;
                p.last_ok_at = now;
                self.quarantine.write().remove(id);
            }
            let _ = self.db.upsert_proxy(p);
            self.bump_gen();
        }
    }

    /// Quarantine a failing proxy using exponential backoff (120s -> 300s -> 900s).
    pub fn mark_proxy_failure(&self, route_id: &str, reason: &str) {
        let base = base_proxy_id(route_id);
        if DUAL_STACK_DIRECT_IDS.contains(&base) {
            return;
        }
        self.mark_proxy_failure_inner(base);
        let mut list = self.proxies.write();
        if let Some(p) = list.iter_mut().find(|x| x.id == base) {
            let extra = proxy_extra_secrets(p);
            p.last_error = redact_proxy_secrets(reason, &extra);
            let _ = self.db.upsert_proxy(p);
        }
        self.bump_gen();
    }

    fn mark_proxy_failure_inner(&self, base_id: &str) {
        let now = unix_now_f64();
        let mut q = self.quarantine.write();
        let entry = q.entry(base_id.to_string()).or_default();
        let idx = (entry.strikes as usize).min(QUARANTINE_STEPS_SECS.len() - 1);
        entry.until = now + QUARANTINE_STEPS_SECS[idx];
        entry.strikes = entry.strikes.saturating_add(1);
    }

    pub fn mark_proxy_success(&self, route_id: &str) {
        let base = base_proxy_id(route_id);
        if DUAL_STACK_DIRECT_IDS.contains(&base) {
            return;
        }
        self.quarantine.write().remove(base);
    }

    /// Check if `host_key` / `url` matches optional `proxy_hosts_filter`.
    pub fn matches_hosts_filter(settings: &AppSettings, url: &str, host_key: &str) -> bool {
        let raw = settings.proxy_hosts_filter.trim();
        if raw.is_empty() {
            return true;
        }
        let host = Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
            .unwrap_or_default();
        for tok in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let t = tok.trim().to_ascii_lowercase();
            if t.is_empty() {
                continue;
            }
            if !host_key.is_empty() && host_key.eq_ignore_ascii_case(&t) {
                return true;
            }
            if host == t || host.ends_with(&format!(".{t}")) {
                return true;
            }
        }
        false
    }

    /// Resolve the best route for a download/request honoring all v1.8.14 bypass, fail-closed,
    /// cooldown, dual-stack, and sticky-affinity rules.
    #[allow(clippy::too_many_arguments)]
    pub fn pick_route(
        &self,
        settings: &AppSettings,
        quotas: &QuotaTracker,
        url: &str,
        host_key_hint: &str,
        quality_label: &str,
        excluded_routes: &HashSet<String>,
        preferred_route_id: Option<&str>,
    ) -> Result<RouteSpec, NoHealthyProxyError> {
        // 1. Loopback always direct
        if is_loopback_url(url) {
            return Ok(RouteSpec::direct());
        }

        // 2. Debrid bypass (when enabled)
        let debrid_configured =
            settings.debrid_provider != "none" && !settings.debrid_api_key.trim().is_empty();
        let is_debrid =
            quality_label == "Debrid Direct" || (debrid_configured && is_debrid_cdn_url(url));
        if is_debrid && settings.proxy_bypass_debrid {
            return Ok(RouteSpec::direct());
        }

        let hk = if !host_key_hint.is_empty() {
            host_key_hint.to_string()
        } else {
            host_key_from_url(url)
        };
        let ip_scoped = hk.is_empty() || is_ip_scoped_quota_host(&hk);
        let now = unix_now_f64();

        // Helper: find healthy enabled proxies not excluded and not cooled down
        let healthy_proxies = |prefer_non_tor: bool| -> Vec<ProxyEntry> {
            let list = self.proxies.read();
            let q = self.quarantine.read();
            let lru = self.lru_used.read();
            let mut cands: Vec<ProxyEntry> = list
                .iter()
                .filter(|p| {
                    if !p.enabled {
                        return false;
                    }
                    if q.get(&p.id).map(|s| s.until > now).unwrap_or(false) {
                        return false;
                    }
                    if excluded_routes.contains(&p.id) {
                        return false;
                    }
                    if !hk.is_empty() && quotas.is_route_cooling(&hk, &p.id).is_some() {
                        return false;
                    }
                    true
                })
                .cloned()
                .collect();

            cands.sort_by(|a, b| {
                b.priority
                    .cmp(&a.priority)
                    .then_with(|| {
                        if prefer_non_tor {
                            a.tor_isolate.cmp(&b.tor_isolate)
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .then_with(|| {
                        let la = lru.get(&a.id).copied().unwrap_or(0.0);
                        let lb = lru.get(&b.id).copied().unwrap_or(0.0);
                        la.partial_cmp(&lb).unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| {
                        a.created_at
                            .partial_cmp(&b.created_at)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
            });
            cands
        };

        let make_proxy_spec = |entry: &ProxyEntry, explicit_session: Option<&str>| -> RouteSpec {
            let tok = if entry.is_rotating() {
                explicit_session
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| Some(new_short_id()))
            } else {
                None
            };
            let (proxy_url, resolved_host, user, pass) =
                build_entry_proxy_parts(entry, tok.as_deref());
            let host_fmt = if resolved_host.contains(':') && !resolved_host.starts_with('[') {
                format!("[{resolved_host}]")
            } else {
                resolved_host.clone()
            };
            let redacted_url = if !user.is_empty() || !pass.is_empty() {
                format!("{}://***@{}:{}", entry.scheme, host_fmt, entry.port)
            } else {
                format!("{}://{}:{}", entry.scheme, host_fmt, entry.port)
            };
            let route_id = match tok {
                Some(t) => format!("{}#{t}", entry.id),
                None => entry.id.clone(),
            };
            self.lru_used
                .write()
                .insert(entry.id.clone(), unix_now_f64());
            RouteSpec {
                route_id,
                label: entry.display_label(),
                proxy_url: Some(proxy_url),
                redacted_url,
                is_direct: false,
                scheme: entry.scheme.clone(),
                host: resolved_host,
                port: entry.port,
                username: user,
                password: pass,
                local_address: None,
            }
        };

        // Honor sticky preferred route if proxy mode is enabled and route is healthy, not excluded,
        // and not on cooldown (including rotating `#session` routes), preserving `#session` tokens.
        if settings.proxy_mode != "off"
            && let Some(pref) = preferred_route_id
        {
            let pref_base = base_proxy_id(pref);
            let pref_session = pref
                .split_once('#')
                .map(|(_, s)| s)
                .filter(|s| !s.is_empty());
            if !pref_base.is_empty()
                && !DUAL_STACK_DIRECT_IDS.contains(&pref_base)
                && !excluded_routes.contains(pref_base)
                && !excluded_routes.contains(pref)
                && (hk.is_empty() || quotas.is_route_cooling(&hk, pref).is_none())
            {
                let cands = healthy_proxies(false);
                if let Some(found) = cands.iter().find(|p| p.id == pref_base) {
                    return Ok(make_proxy_spec(found, pref_session));
                }
            }
        }

        match settings.proxy_mode.as_str() {
            "always_proxy" => {
                let cands = healthy_proxies(true);
                if cands.is_empty() {
                    return Err(NoHealthyProxyError(
                        "Always Use Proxy Pool is enabled, but no healthy proxy is available (fail-closed)."
                            .into(),
                    ));
                }
                // Round-robin within top (priority, non-tor) tier using a deterministic
                // `(created_at, id)` order rather than mutating LRU order so equal-priority
                // proxies rotate strictly round-robin with zero starvation.
                let top_prio = cands[0].priority;
                let top_tor = cands[0].tor_isolate;
                let mut tier: Vec<&ProxyEntry> = cands
                    .iter()
                    .take_while(|p| p.priority == top_prio && p.tor_isolate == top_tor)
                    .collect();
                tier.sort_by(|a, b| {
                    a.created_at
                        .total_cmp(&b.created_at)
                        .then_with(|| a.id.cmp(&b.id))
                });
                let idx = (self.rr_cursor.fetch_add(1, Ordering::Relaxed) as usize) % tier.len();
                Ok(make_proxy_spec(tier[idx], None))
            }
            "auto_rotate" => {
                let direct_cooling =
                    !hk.is_empty() && quotas.is_route_cooling(&hk, "direct").is_some();
                let filter_match = Self::matches_hosts_filter(settings, url, &hk);

                // Use direct first if not excluded and not cooling
                if !excluded_routes.contains("direct") && !direct_cooling {
                    return Ok(RouteSpec::direct());
                }
                // Try rotating to a healthy proxy for IP-scoped hosts matching filter
                if ip_scoped && filter_match {
                    let cands = healthy_proxies(false);
                    if let Some(first) = cands.first() {
                        return Ok(make_proxy_spec(first, None));
                    }
                }
                // Dual-stack direct failover: Happy Eyeballs RFC 8305 already prefers IPv6 on
                // `direct`, so try `direct_ipv4` first to switch IP family on the very first hop.
                if ip_scoped
                    && settings.dual_stack_failover
                    && self.dual_stack_ok.load(Ordering::Relaxed)
                {
                    if !excluded_routes.contains("direct_ipv4")
                        && quotas.is_route_cooling(&hk, "direct_ipv4").is_none()
                    {
                        return Ok(RouteSpec::direct_ipv4());
                    }
                    if !excluded_routes.contains("direct_ipv6")
                        && quotas.is_route_cooling(&hk, "direct_ipv6").is_none()
                    {
                        return Ok(RouteSpec::direct_ipv6());
                    }
                }
                Ok(RouteSpec::direct())
            }
            _ => {
                // "off": Direct only, plus out-of-the-box Dual-Stack Direct Failover when enabled!
                let direct_cooling =
                    !hk.is_empty() && quotas.is_route_cooling(&hk, "direct").is_some();
                if (!direct_cooling && !excluded_routes.contains("direct")) || !ip_scoped {
                    return Ok(RouteSpec::direct());
                }
                if settings.dual_stack_failover && self.dual_stack_ok.load(Ordering::Relaxed) {
                    if !excluded_routes.contains("direct_ipv4")
                        && quotas.is_route_cooling(&hk, "direct_ipv4").is_none()
                    {
                        return Ok(RouteSpec::direct_ipv4());
                    }
                    if !excluded_routes.contains("direct_ipv6")
                        && quotas.is_route_cooling(&hk, "direct_ipv6").is_none()
                    {
                        return Ok(RouteSpec::direct_ipv6());
                    }
                }
                Ok(RouteSpec::direct())
            }
        }
    }

    /// Candidate route IDs for quota auto-resume calculation.
    pub fn candidate_route_ids(&self, settings: &AppSettings) -> Vec<String> {
        let mut ids: Vec<String> = if settings.proxy_mode != "off" {
            let now = unix_now_f64();
            let list = self.proxies.read();
            let q = self.quarantine.read();
            list.iter()
                .filter(|p| p.enabled && q.get(&p.id).map(|s| s.until <= now).unwrap_or(true))
                .map(|p| p.id.clone())
                .collect()
        } else {
            Vec::new()
        };
        if settings.proxy_mode != "always_proxy" {
            ids.insert(0, "direct".into());
            if settings.dual_stack_failover && self.dual_stack_ok.load(Ordering::Relaxed) {
                ids.push("direct_ipv4".into());
                ids.push("direct_ipv6".into());
            }
        }
        ids
    }

    /// Non-blocking concurrent scan of well-known local VPN & SOCKS5/HTTP proxy ports.
    /// Probes Clash mixed-port (`127.0.0.1:7890`) as SOCKS5 first (`socks5h`) with HTTP fallback.
    pub async fn discover_local_proxies(&self) -> Vec<ProxyEntry> {
        let specs = [
            LocalProxyProbeSpec {
                id: "auto_tor_9050",
                label: "Local Tor (9050)",
                host: "127.0.0.1",
                port: 9050,
                kind: LocalProbeKind::Socks5 { tor_isolate: true },
            },
            LocalProxyProbeSpec {
                id: "auto_tor_9150",
                label: "Tor Browser (9150)",
                host: "127.0.0.1",
                port: 9150,
                kind: LocalProbeKind::Socks5 { tor_isolate: true },
            },
            LocalProxyProbeSpec {
                id: "auto_socks5_1080",
                label: "Local SOCKS5 (1080)",
                host: "127.0.0.1",
                port: 1080,
                kind: LocalProbeKind::Socks5 { tor_isolate: false },
            },
            LocalProxyProbeSpec {
                id: "auto_v2ray_10808",
                label: "v2rayN SOCKS5 (10808)",
                host: "127.0.0.1",
                port: 10808,
                kind: LocalProbeKind::Socks5 { tor_isolate: false },
            },
            LocalProxyProbeSpec {
                id: "auto_warp_40000",
                label: "Cloudflare WARP (40000)",
                host: "127.0.0.1",
                port: 40000,
                kind: LocalProbeKind::Socks5 { tor_isolate: false },
            },
            LocalProxyProbeSpec {
                id: "auto_mullvad_wg",
                label: "Mullvad WireGuard",
                host: "10.64.0.1",
                port: 1080,
                kind: LocalProbeKind::Socks5 { tor_isolate: false },
            },
            LocalProxyProbeSpec {
                id: "auto_clash_7890",
                label: "Clash Proxy (7890)",
                host: "127.0.0.1",
                port: 7890,
                kind: LocalProbeKind::MixedSocks5ThenHttp,
            },
            LocalProxyProbeSpec {
                id: "auto_privoxy_8118",
                label: "Privoxy (8118)",
                host: "127.0.0.1",
                port: 8118,
                kind: LocalProbeKind::Http,
            },
        ];
        self.discover_local_proxies_with_specs(&specs, Duration::from_millis(450))
            .await
    }

    async fn discover_local_proxies_with_specs(
        &self,
        specs: &[LocalProxyProbeSpec],
        timeout: Duration,
    ) -> Vec<ProxyEntry> {
        let mut join_set = tokio::task::JoinSet::new();
        for (idx, spec) in specs.iter().copied().enumerate() {
            join_set.spawn(async move {
                let detected = match spec.kind {
                    LocalProbeKind::Socks5 { tor_isolate } => {
                        if probe_socks5_handshake(spec.host, spec.port, timeout).await {
                            Some(("socks5h", tor_isolate))
                        } else {
                            None
                        }
                    }
                    LocalProbeKind::MixedSocks5ThenHttp => {
                        if probe_socks5_handshake(spec.host, spec.port, timeout).await {
                            Some(("socks5h", false))
                        } else if probe_http_proxy_port(spec.host, spec.port, timeout).await {
                            Some(("http", false))
                        } else {
                            None
                        }
                    }
                    LocalProbeKind::Http => {
                        if probe_http_proxy_port(spec.host, spec.port, timeout).await {
                            Some(("http", false))
                        } else {
                            None
                        }
                    }
                };
                detected.map(|(scheme, tor_isolate)| {
                    (
                        idx,
                        ProxyEntry {
                            id: spec.id.into(),
                            label: spec.label.into(),
                            scheme: scheme.into(),
                            host: spec.host.into(),
                            port: spec.port,
                            username: String::new(),
                            password: String::new(),
                            enabled: true,
                            tor_isolate,
                            priority: if tor_isolate { -5 } else { 5 },
                            last_ip: String::new(),
                            last_latency_ms: None,
                            last_ok_at: unix_now_f64(),
                            last_error: String::new(),
                            created_at: unix_now_f64(),
                        },
                    )
                })
            });
        }

        let mut results: Vec<(usize, ProxyEntry)> = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok(Some(item)) = res {
                results.push(item);
            }
        }
        results.sort_by_key(|(idx, _)| *idx);

        let mut found = Vec::new();
        for (_, entry) in results {
            if self.add_or_skip_duplicate(entry.clone()).unwrap_or(false) {
                found.push(entry);
            }
        }
        if !found.is_empty() {
            self.bump_gen();
        }
        found
    }
}

#[derive(Clone, Copy)]
enum LocalProbeKind {
    Socks5 { tor_isolate: bool },
    MixedSocks5ThenHttp,
    Http,
}

#[derive(Clone, Copy)]
struct LocalProxyProbeSpec {
    id: &'static str,
    label: &'static str,
    host: &'static str,
    port: u16,
    kind: LocalProbeKind,
}

const RELAY_MAX_LINE_BYTES: usize = 8 * 1024;
const RELAY_MAX_HEADERS: usize = 128;
const RELAY_MAX_RESP_HEADER_BYTES: usize = 64 * 1024;
const RELAY_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_RESP_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Async local HTTP CONNECT / HTTP forward proxy tunneling traffic to an upstream SOCKS5h proxy
/// with `remote_dns = true`, per-instance Basic auth (`aether:<random-hex>`), bounded header
/// parsing, stripping `Proxy-*` headers, and blocking loopback/internal SSRF with `403`.
pub struct LocalSocksHttpRelay {
    /// Authenticated proxy URL (`http://aether:<token>@127.0.0.1:<port>`).
    pub proxy_url: String,
    /// Unauthenticated listen endpoint (`http://127.0.0.1:<port>`) for clients that supply
    /// credentials out-of-band (e.g. Chromium `--proxy-server` + CDP `Fetch.authRequired`).
    pub listen_url: String,
    pub auth_username: String,
    pub auth_password: String,
    pub port: u16,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

struct RelayUpstreamConfig {
    socks_host: String,
    socks_port: u16,
    username: String,
    password: String,
    expected_auth_b64: String,
}

const RELAY_MAX_CONCURRENT_CONNS: usize = 256;
const RELAY_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const RELAY_PEER_EOF_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

#[inline]
fn relay_elapsed_ms(start: tokio::time::Instant) -> u64 {
    start.elapsed().as_millis().min(u64::MAX as u128) as u64
}

/// Copy bytes from `reader` to `writer` while enforcing an idle timeout using a single
/// hoisted timer (coalesced at 250ms) and 64 KiB heap buffer to minimize syscalls and
/// Tokio timer-wheel churn at gigabit speeds.
async fn copy_with_idle_timeout<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
) -> std::io::Result<u64>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    let mut last_activity = tokio::time::Instant::now();
    let mut armed = last_activity + idle_timeout;
    let sleep = tokio::time::sleep_until(armed);
    tokio::pin!(sleep);
    loop {
        let n = loop {
            tokio::select! {
                biased;
                res = reader.read(&mut buf) => match res {
                    Ok(0) => return Ok(total),
                    Ok(n) => {
                        last_activity = tokio::time::Instant::now();
                        let next_dl = last_activity + idle_timeout;
                        if sleep.is_elapsed()
                            || next_dl.saturating_duration_since(armed) >= Duration::from_millis(250)
                        {
                            armed = next_dl;
                            sleep.as_mut().reset(armed);
                        }
                        break n;
                    }
                    Err(e) => return Err(e),
                },
                _ = &mut sleep => {
                    let now_t = tokio::time::Instant::now();
                    let actual_dl = last_activity + idle_timeout;
                    if now_t >= actual_dl {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "relay stream idle timeout",
                        ));
                    }
                    armed = actual_dl;
                    sleep.as_mut().reset(armed);
                }
            }
        };
        let mut written = 0usize;
        while written < n {
            tokio::select! {
                biased;
                res = writer.write(&buf[written..n]) => match res {
                    Ok(0) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "relay write returned 0 bytes",
                        ));
                    }
                    Ok(w) => {
                        written += w;
                        total = total.saturating_add(w as u64);
                        last_activity = tokio::time::Instant::now();
                        let next_dl = last_activity + idle_timeout;
                        if sleep.is_elapsed()
                            || next_dl.saturating_duration_since(armed) >= Duration::from_millis(250)
                        {
                            armed = next_dl;
                            sleep.as_mut().reset(armed);
                        }
                    }
                    Err(e) => return Err(e),
                },
                _ = &mut sleep => {
                    let now_t = tokio::time::Instant::now();
                    let actual_dl = last_activity + idle_timeout;
                    if now_t >= actual_dl {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "relay write idle timeout",
                        ));
                    }
                    armed = actual_dl;
                    sleep.as_mut().reset(armed);
                }
            }
        }
    }
}

/// Copy one direction of a bidirectional tunnel sharing a monotonic `last_activity_ms`
/// timestamp across both directions. Only expires when *both* directions have been idle for
/// `idle_timeout`, using a single hoisted `Sleep` timer and 64 KiB heap buffer.
async fn copy_half_with_shared_idle<R, W>(
    reader: &mut R,
    writer: &mut W,
    start: tokio::time::Instant,
    last_activity_ms: &AtomicU64,
    idle_timeout: Duration,
    drain_on_peer_eof: Option<(&AtomicBool, &tokio::sync::Notify, Duration)>,
) -> std::io::Result<u64>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    let mut armed = tokio::time::Instant::now() + idle_timeout;
    let sleep = tokio::time::sleep_until(armed);
    tokio::pin!(sleep);

    loop {
        let n = loop {
            let peer_closed = drain_on_peer_eof
                .as_ref()
                .is_some_and(|(flag, _, _)| flag.load(Ordering::Acquire));
            let active_timeout = if let Some((_, _, drain_timeout)) = drain_on_peer_eof
                && peer_closed
            {
                idle_timeout.min(drain_timeout)
            } else {
                idle_timeout
            };

            let now_ms = relay_elapsed_ms(start);
            let last_ms = last_activity_ms.load(Ordering::Acquire);
            let since_activity = Duration::from_millis(now_ms.saturating_sub(last_ms));
            if since_activity >= active_timeout {
                if peer_closed {
                    return Ok(total);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "relay stream idle timeout",
                ));
            }
            let wait = active_timeout
                .saturating_sub(since_activity)
                .max(Duration::from_millis(1));
            let target_dl = tokio::time::Instant::now() + wait;
            if peer_closed
                || sleep.is_elapsed()
                || target_dl < armed
                || target_dl.saturating_duration_since(armed) >= Duration::from_millis(250)
            {
                armed = target_dl;
                sleep.as_mut().reset(armed);
            }

            if let Some((flag, notify, _)) = drain_on_peer_eof
                && !peer_closed
            {
                let notified = notify.notified();
                tokio::pin!(notified);
                if flag.load(Ordering::Acquire) {
                    continue;
                }
                tokio::select! {
                    biased;
                    res = reader.read(&mut buf) => match res {
                        Ok(0) => {
                            last_activity_ms.fetch_max(relay_elapsed_ms(start), Ordering::AcqRel);
                            return Ok(total);
                        }
                        Ok(n) => {
                            last_activity_ms.fetch_max(relay_elapsed_ms(start), Ordering::AcqRel);
                            break n;
                        }
                        Err(e) => return Err(e),
                    },
                    _ = &mut notified => continue,
                    _ = &mut sleep => continue,
                }
            } else {
                tokio::select! {
                    biased;
                    res = reader.read(&mut buf) => match res {
                        Ok(0) => {
                            last_activity_ms.fetch_max(relay_elapsed_ms(start), Ordering::AcqRel);
                            return Ok(total);
                        }
                        Ok(n) => {
                            last_activity_ms.fetch_max(relay_elapsed_ms(start), Ordering::AcqRel);
                            break n;
                        }
                        Err(e) => return Err(e),
                    },
                    _ = &mut sleep => continue,
                }
            }
        };

        let mut written = 0usize;
        while written < n {
            let peer_closed = drain_on_peer_eof
                .as_ref()
                .is_some_and(|(flag, _, _)| flag.load(Ordering::Acquire));
            let active_timeout = if let Some((_, _, drain_timeout)) = drain_on_peer_eof
                && peer_closed
            {
                idle_timeout.min(drain_timeout)
            } else {
                idle_timeout
            };

            let now_ms = relay_elapsed_ms(start);
            let last_ms = last_activity_ms.load(Ordering::Acquire);
            let since_activity = Duration::from_millis(now_ms.saturating_sub(last_ms));
            if since_activity >= active_timeout {
                if peer_closed {
                    return Ok(total);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "relay write idle timeout",
                ));
            }
            let wait = active_timeout
                .saturating_sub(since_activity)
                .max(Duration::from_millis(1));
            let target_dl = tokio::time::Instant::now() + wait;
            if peer_closed
                || sleep.is_elapsed()
                || target_dl < armed
                || target_dl.saturating_duration_since(armed) >= Duration::from_millis(250)
            {
                armed = target_dl;
                sleep.as_mut().reset(armed);
            }

            tokio::select! {
                biased;
                res = writer.write(&buf[written..n]) => match res {
                    Ok(0) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "relay write returned 0 bytes",
                        ));
                    }
                    Ok(w) => {
                        written += w;
                        total = total.saturating_add(w as u64);
                        last_activity_ms.fetch_max(relay_elapsed_ms(start), Ordering::AcqRel);
                    }
                    Err(e) => return Err(e),
                },
                _ = &mut sleep => continue,
            }
        }
    }
}

async fn copy_bidirectional_halves_with_idle_timeout<CR, CW, UR, UW>(
    mut cr: CR,
    mut cw: CW,
    mut ur: UR,
    mut uw: UW,
    idle_timeout: Duration,
    peer_eof_drain_timeout: Duration,
) -> std::io::Result<()>
where
    CR: AsyncReadExt + Unpin,
    CW: AsyncWriteExt + Unpin,
    UR: AsyncReadExt + Unpin,
    UW: AsyncWriteExt + Unpin,
{
    let start = tokio::time::Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let u2c_eof = Arc::new(AtomicBool::new(false));
    let u2c_eof_notify = Arc::new(tokio::sync::Notify::new());

    let c2u_last = Arc::clone(&last_activity_ms);
    let c2u_eof = Arc::clone(&u2c_eof);
    let c2u_notify = Arc::clone(&u2c_eof_notify);
    let c2u = async move {
        let res = copy_half_with_shared_idle(
            &mut cr,
            &mut uw,
            start,
            &c2u_last,
            idle_timeout,
            Some((&c2u_eof, &c2u_notify, peer_eof_drain_timeout)),
        )
        .await;
        if res.is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(2), uw.shutdown()).await;
        }
        res
    };

    let u2c_last = Arc::clone(&last_activity_ms);
    let u2c_eof_flag = Arc::clone(&u2c_eof);
    let u2c_notify = Arc::clone(&u2c_eof_notify);
    let u2c = async move {
        let res =
            copy_half_with_shared_idle(&mut ur, &mut cw, start, &u2c_last, idle_timeout, None)
                .await;
        if res.is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(2), cw.shutdown()).await;
            u2c_eof_flag.store(true, Ordering::Release);
            u2c_notify.notify_waiters();
        }
        res
    };

    tokio::pin!(c2u);
    tokio::pin!(u2c);

    tokio::select! {
        r1 = &mut c2u => {
            match r1 {
                Ok(_) => {
                    u2c.await?;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        r2 = &mut u2c => {
            match r2 {
                Ok(_) => match c2u.await {
                    Ok(_) => Ok(()),
                    Err(e) if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::NotConnected
                            | std::io::ErrorKind::UnexpectedEof
                    ) => Ok(()),
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            }
        }
    }
}

async fn copy_bidirectional_with_idle_timeout(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    idle_timeout: Duration,
) -> std::io::Result<()> {
    let (cr, cw) = client.split();
    let (ur, uw) = upstream.split();
    copy_bidirectional_halves_with_idle_timeout(
        cr,
        cw,
        ur,
        uw,
        idle_timeout,
        RELAY_PEER_EOF_DRAIN_TIMEOUT,
    )
    .await
}

impl LocalSocksHttpRelay {
    pub async fn start(
        socks_host: String,
        socks_port: u16,
        username: String,
        password: String,
    ) -> Result<Self> {
        let std_listener = crate::platform::bind_exclusive_loopback_with_backlog(256)?;
        std_listener.set_nonblocking(true)?;
        let port = std_listener.local_addr()?.port();
        let listener = TcpListener::from_std(std_listener)?;
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

        let auth_username = "aether".to_string();
        let auth_password = uuid::Uuid::new_v4().simple().to_string();
        let expected_auth_b64 =
            base64_encode(format!("{auth_username}:{auth_password}").as_bytes());
        let listen_url = format!("http://127.0.0.1:{port}");
        let proxy_url = format!("http://{auth_username}:{auth_password}@127.0.0.1:{port}");

        let cfg = Arc::new(RelayUpstreamConfig {
            socks_host,
            socks_port,
            username,
            password,
            expected_auth_b64,
        });
        let conn_sem = Arc::new(tokio::sync::Semaphore::new(RELAY_MAX_CONCURRENT_CONNS));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    res = listener.accept() => {
                        let Ok((client, _)) = res else { continue };
                        let _ = client.set_nodelay(true);
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            drop(client);
                            continue;
                        };
                        let cfg = cfg.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = handle_relay_client(client, &cfg).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            proxy_url,
            listen_url,
            auth_username,
            auth_password,
            port,
            stop_tx: Some(stop_tx),
        })
    }
}

impl Drop for LocalSocksHttpRelay {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

enum RelayLineError {
    LineTooLong,
    Timeout,
    Io(std::io::Error),
}

async fn read_bounded_line<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> std::result::Result<Option<String>, RelayLineError> {
    let mut buf = Vec::with_capacity(256);
    loop {
        let chunk = match tokio::time::timeout_at(deadline, reader.fill_buf()).await {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return Err(RelayLineError::Io(e)),
            Err(_) => return Err(RelayLineError::Timeout),
        };
        if chunk.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if buf.len() + take > max_bytes {
                return Err(RelayLineError::LineTooLong);
            }
            buf.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        let take = chunk.len();
        if buf.len() + take > max_bytes {
            return Err(RelayLineError::LineTooLong);
        }
        buf.extend_from_slice(chunk);
        reader.consume(take);
    }
}

fn verify_proxy_auth_headers(headers: &[String], expected_b64: &str) -> bool {
    let mut matched = false;
    for h in headers {
        let Some((name, val)) = h.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let mut parts = val.split_whitespace();
        let Some(scheme) = parts.next() else {
            return false;
        };
        let Some(token) = parts.next() else {
            return false;
        };
        if parts.next().is_some()
            || !scheme.eq_ignore_ascii_case("basic")
            || !constant_time_eq(token.as_bytes(), expected_b64.as_bytes())
        {
            return false;
        }
        matched = true;
    }
    matched
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

enum PlainHttpFramingError {
    BadRequest,
    NotImplemented,
}

/// Parse single-request body framing (`Content-Length` / `Transfer-Encoding`) on plain-HTTP requests.
fn parse_plain_http_request_body_len(
    headers: &[String],
) -> std::result::Result<u64, PlainHttpFramingError> {
    let mut has_te = false;
    let mut cl_val: Option<u64> = None;

    for h in headers {
        let Some((name, val)) = h.split_once(':') else {
            continue;
        };
        let nl = name.trim().to_ascii_lowercase();
        if nl == "transfer-encoding" {
            has_te = true;
        } else if nl == "content-length" {
            for part in val.split(',') {
                let t = part.trim();
                if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(PlainHttpFramingError::BadRequest);
                }
                let parsed = t
                    .parse::<u64>()
                    .map_err(|_| PlainHttpFramingError::BadRequest)?;
                if let Some(prev) = cl_val {
                    if prev != parsed {
                        return Err(PlainHttpFramingError::BadRequest);
                    }
                } else {
                    cl_val = Some(parsed);
                }
            }
        }
    }

    if has_te {
        return Err(if cl_val.is_some() {
            PlainHttpFramingError::BadRequest
        } else {
            PlainHttpFramingError::NotImplemented
        });
    }
    Ok(cl_val.unwrap_or(0))
}

fn should_strip_plain_http_req_header(h: &str) -> bool {
    let trimmed = h.trim_start();
    if let Some((name, _)) = trimmed.split_once(':') {
        let nl = name.trim().to_ascii_lowercase();
        return nl.starts_with("proxy-") || nl == "connection" || nl == "keep-alive";
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("proxy-")
        || lower.starts_with("connection:")
        || lower.starts_with("keep-alive:")
}

fn should_strip_plain_http_resp_header(h: &str) -> bool {
    let trimmed = h.trim_start();
    if let Some((name, _)) = trimmed.split_once(':') {
        let nl = name.trim().to_ascii_lowercase();
        return nl == "connection" || nl == "keep-alive" || nl == "proxy-connection";
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("connection:")
        || lower.starts_with("keep-alive:")
        || lower.starts_with("proxy-connection:")
}

async fn read_bounded_line_with_upload_gate<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
    deadline: &mut Option<tokio::time::Instant>,
    upload_done_rx: &mut Option<tokio::sync::oneshot::Receiver<()>>,
    resp_header_timeout: Duration,
) -> std::result::Result<Option<String>, RelayLineError> {
    let mut buf = Vec::with_capacity(256);
    loop {
        if let Some(dl) = *deadline {
            match tokio::time::timeout_at(dl, reader.fill_buf()).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(RelayLineError::Io(e)),
                Err(_) => return Err(RelayLineError::Timeout),
            }
        } else if let Some(rx) = upload_done_rx.as_mut() {
            let ready = tokio::select! {
                biased;
                res = reader.fill_buf() => {
                    let _ = res.map_err(RelayLineError::Io)?;
                    true
                }
                _ = rx => {
                    *upload_done_rx = None;
                    *deadline = Some(tokio::time::Instant::now() + resp_header_timeout);
                    false
                }
            };
            if !ready {
                continue;
            }
        } else {
            *deadline = Some(tokio::time::Instant::now() + resp_header_timeout);
            continue;
        }

        let chunk = reader.buffer();
        if chunk.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if buf.len() + take > max_bytes {
                return Err(RelayLineError::LineTooLong);
            }
            buf.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        let take = chunk.len();
        if buf.len() + take > max_bytes {
            return Err(RelayLineError::LineTooLong);
        }
        buf.extend_from_slice(chunk);
        reader.consume(take);
    }
}

/// Read bounded upstream HTTP response headers (<= 64 KiB), strip `Connection:` / `Keep-Alive:`,
/// inject `Connection: close\r\n`, stream response body to `client_w`, and shut down `client_w`.
///
/// When `upload_done_rx` is `Some`, interim (`100 Continue`) and early (`401`/`413`) responses
/// are read and forwarded immediately without expiring `RELAY_RESP_HEADER_TIMEOUT`; the timeout
/// deadline is armed once `upload_done_rx` resolves (or immediately when `upload_done_rx` is `None`).
async fn relay_upstream_http_response<R, W>(
    upstream_r: &mut R,
    client_w: &mut W,
    req_is_head: bool,
    upload_done_rx: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<bool>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    relay_upstream_http_response_with_timeout(
        upstream_r,
        client_w,
        req_is_head,
        upload_done_rx,
        RELAY_RESP_HEADER_TIMEOUT,
    )
    .await
}

async fn relay_upstream_http_response_with_timeout<R, W>(
    upstream_r: &mut R,
    client_w: &mut W,
    req_is_head: bool,
    mut upload_done_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    resp_header_timeout: Duration,
) -> Result<bool>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut deadline = if upload_done_rx.is_some() {
        None
    } else {
        Some(tokio::time::Instant::now() + resp_header_timeout)
    };
    let mut reader = BufReader::new(upstream_r);
    let mut total_hdr_bytes = 0usize;

    let (status_code, resp_has_te, resp_cl) = loop {
        let status_line = match read_bounded_line_with_upload_gate(
            &mut reader,
            RELAY_MAX_LINE_BYTES,
            &mut deadline,
            &mut upload_done_rx,
            resp_header_timeout,
        )
        .await
        {
            Ok(Some(line)) => line,
            Ok(None) => return Ok(false),
            Err(RelayLineError::LineTooLong) => {
                drop(reader);
                let _ = client_w
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = client_w.shutdown().await;
                return Ok(true);
            }
            Err(RelayLineError::Timeout) => {
                return Err(anyhow!("upstream response header timeout"));
            }
            Err(RelayLineError::Io(e)) => return Err(e.into()),
        };
        total_hdr_bytes = total_hdr_bytes.saturating_add(status_line.len());
        if total_hdr_bytes > RELAY_MAX_RESP_HEADER_BYTES {
            drop(reader);
            let _ = client_w
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = client_w.shutdown().await;
            return Ok(true);
        }

        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let mut resp_headers = Vec::new();
        loop {
            match read_bounded_line_with_upload_gate(
                &mut reader,
                RELAY_MAX_LINE_BYTES,
                &mut deadline,
                &mut upload_done_rx,
                resp_header_timeout,
            )
            .await
            {
                Ok(Some(h)) => {
                    total_hdr_bytes = total_hdr_bytes.saturating_add(h.len());
                    if total_hdr_bytes > RELAY_MAX_RESP_HEADER_BYTES {
                        drop(reader);
                        let _ = client_w
                            .write_all(
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = client_w.shutdown().await;
                        return Ok(true);
                    }
                    if h == "\r\n" || h == "\n" {
                        break;
                    }
                    resp_headers.push(h);
                }
                Ok(None) => {
                    return Err(anyhow!("upstream closed connection mid-response headers"));
                }
                Err(RelayLineError::LineTooLong) => {
                    drop(reader);
                    let _ = client_w
                        .write_all(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = client_w.shutdown().await;
                    return Ok(true);
                }
                Err(RelayLineError::Timeout) => {
                    return Err(anyhow!("upstream response header timeout"));
                }
                Err(RelayLineError::Io(e)) => return Err(e.into()),
            }
        }

        // Forward interim 1xx responses (e.g. 100 Continue), rejecting 101 Switching Protocols
        if (100..200).contains(&status_code) {
            if status_code == 101 {
                drop(reader);
                let _ = client_w
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = client_w.shutdown().await;
                return Ok(true);
            }
            let mut interim = status_line;
            for h in &resp_headers {
                interim.push_str(h);
            }
            interim.push_str("\r\n");
            client_w.write_all(interim.as_bytes()).await?;
            continue;
        }

        let mut has_te = false;
        let mut cl_val: Option<u64> = None;
        let mut cl_conflict = false;
        let mut out = status_line;
        for h in &resp_headers {
            if should_strip_plain_http_resp_header(h) {
                continue;
            }
            if let Some((name, val)) = h.trim_start().split_once(':') {
                let nl = name.trim().to_ascii_lowercase();
                if nl == "transfer-encoding" {
                    has_te = true;
                } else if nl == "content-length" {
                    for seg in val.split(',') {
                        let t = seg.trim();
                        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                            cl_conflict = true;
                            break;
                        }
                        if let Ok(parsed) = t.parse::<u64>() {
                            if let Some(prev) = cl_val
                                && prev != parsed
                            {
                                cl_conflict = true;
                                break;
                            }
                            cl_val = Some(parsed);
                        } else {
                            cl_conflict = true;
                            break;
                        }
                    }
                }
            }
            out.push_str(h);
        }
        if cl_conflict {
            let _ = client_w
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = client_w.shutdown().await;
            return Ok(true);
        }
        out.push_str("Connection: close\r\n\r\n");
        client_w.write_all(out.as_bytes()).await?;
        break (status_code, has_te, cl_val);
    };

    let buffered_body = reader.buffer().to_vec();
    let up_inner = reader.into_inner();

    let no_body = req_is_head || matches!(status_code, 204 | 304);
    if !no_body {
        if !resp_has_te && let Some(body_len) = resp_cl {
            let from_buf = (buffered_body.len() as u64).min(body_len) as usize;
            if from_buf > 0 {
                client_w.write_all(&buffered_body[..from_buf]).await?;
            }
            let remaining = body_len - from_buf as u64;
            if remaining > 0 {
                let mut limited = up_inner.take(remaining);
                let _ =
                    copy_with_idle_timeout(&mut limited, client_w, RELAY_BODY_IDLE_TIMEOUT).await;
            }
        } else {
            if !buffered_body.is_empty() {
                client_w.write_all(&buffered_body).await?;
            }
            let _ = copy_with_idle_timeout(up_inner, client_w, RELAY_BODY_IDLE_TIMEOUT).await;
        }
    }
    let _ = client_w.shutdown().await;
    Ok(true)
}

async fn handle_relay_client(mut client: TcpStream, cfg: &RelayUpstreamConfig) -> Result<()> {
    let deadline = tokio::time::Instant::now() + RELAY_HEADER_TIMEOUT;
    let mut reader = BufReader::new(&mut client);

    let req_line = match read_bounded_line(&mut reader, RELAY_MAX_LINE_BYTES, deadline).await {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(RelayLineError::LineTooLong) => {
            drop(reader);
            let _ = client
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        Err(RelayLineError::Timeout) => return Err(anyhow!("relay request timeout")),
        Err(RelayLineError::Io(e)) => return Err(e.into()),
    };
    let req_trimmed = req_line.trim_end_matches("\r\n");
    let has_bad_req_ctrl = req_trimmed
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0);
    let parts: Vec<&str> = req_trimmed.split(' ').filter(|s| !s.is_empty()).collect();
    let method_valid = parts.first().is_some_and(|m| {
        !m.is_empty()
            && m.bytes().all(|b| {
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
    });
    let version_valid = parts
        .get(2)
        .is_some_and(|v| matches!(*v, "HTTP/1.0" | "HTTP/1.1"));
    if has_bad_req_ctrl || parts.len() != 3 || !method_valid || !version_valid {
        drop(reader);
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    let mut headers = Vec::new();
    loop {
        match read_bounded_line(&mut reader, RELAY_MAX_LINE_BYTES, deadline).await {
            Ok(Some(h)) => {
                if h == "\r\n" || h == "\n" {
                    break;
                }
                if headers.len() >= RELAY_MAX_HEADERS {
                    drop(reader);
                    let _ = client
                        .write_all(
                            b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    return Ok(());
                }
                // Reject bare CR/LF smuggling, obs-fold continuations lacking `Name:`, and
                // invalid header field-name tokens; normalize any leading whitespace so
                // upstream never receives obs-fold lines while hop-by-hop stripping still works.
                let line_body = h
                    .strip_suffix("\r\n")
                    .or_else(|| h.strip_suffix('\n'))
                    .unwrap_or(&h);
                let trimmed_body = line_body.trim_start_matches([' ', '\t']);
                let bad_hdr = trimmed_body.is_empty()
                    || line_body
                        .bytes()
                        .any(|b| b == b'\r' || b == b'\n' || b == 0)
                    || match trimmed_body.split_once(':') {
                        Some((name, _)) => {
                            name.is_empty()
                                || name.bytes().any(|b| {
                                    !(b.is_ascii_alphanumeric()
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
                                        ))
                                })
                        }
                        None => true,
                    };
                if bad_hdr {
                    drop(reader);
                    let _ = client
                        .write_all(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    return Ok(());
                }
                headers.push(format!("{trimmed_body}\r\n"));
            }
            Ok(None) => return Ok(()),
            Err(RelayLineError::LineTooLong) => {
                drop(reader);
                let _ = client
                    .write_all(
                        b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return Ok(());
            }
            Err(RelayLineError::Timeout) => return Err(anyhow!("relay header timeout")),
            Err(RelayLineError::Io(e)) => return Err(e.into()),
        }
    }
    let buffered_tail = reader.buffer().to_vec();
    drop(reader);

    // Enforce per-instance Basic authentication on every CONNECT and plain-HTTP request
    if !verify_proxy_auth_headers(&headers, &cfg.expected_auth_b64) {
        let _ = client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"AetherDL\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Ok((dst_host, dst_port)) = parse_connect_host_port(target) else {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        };
        if is_loopback_host(&dst_host) || is_internal_host(&dst_host) {
            let _ = client
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        let mut upstream = match socks5h_connect(
            &cfg.socks_host,
            cfg.socks_port,
            &cfg.username,
            &cfg.password,
            &dst_host,
            dst_port,
        )
        .await
        {
            Ok(s) => s,
            Err(_) => {
                let _ = client
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !buffered_tail.is_empty() {
            upstream.write_all(&buffered_tail).await?;
        }
        let _ = copy_bidirectional_with_idle_timeout(
            &mut client,
            &mut upstream,
            RELAY_BODY_IDLE_TIMEOUT,
        )
        .await;
    } else {
        // Plain HTTP forward request: strictly require `http://` scheme, enforce single-request
        // framing + `Connection: close` in both directions so Keep-Alive Request #2 credentials
        // (`Proxy-Authorization`) can NEVER leak upstream, and strip `[`/`]` for IPv6 SOCKS5.
        let Ok(parsed) = Url::parse(target) else {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        };
        if !parsed.scheme().eq_ignore_ascii_case("http") {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        let Some(dst_host) = parsed.host_str().map(str::to_string) else {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        };
        let connect_host = dst_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&dst_host);
        let dst_port = parsed.port_or_known_default().unwrap_or(80);
        if is_loopback_host(connect_host) || is_internal_host(connect_host) {
            let _ = client
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }

        let body_len = match parse_plain_http_request_body_len(&headers) {
            Ok(n) => n,
            Err(PlainHttpFramingError::BadRequest) => {
                let _ = client
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return Ok(());
            }
            Err(PlainHttpFramingError::NotImplemented) => {
                let _ = client
                    .write_all(
                        b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return Ok(());
            }
        };

        let mut upstream = match socks5h_connect(
            &cfg.socks_host,
            cfg.socks_port,
            &cfg.username,
            &cfg.password,
            connect_host,
            dst_port,
        )
        .await
        {
            Ok(s) => s,
            Err(_) => {
                let _ = client
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return Ok(());
            }
        };

        let mut origin_path = parsed.path().to_string();
        if origin_path.is_empty() {
            origin_path = "/".into();
        }
        if let Some(q) = parsed.query() {
            origin_path.push('?');
            origin_path.push_str(q);
        }

        let mut out = format!("{method} {origin_path} {version}\r\n");
        let mut has_host = false;
        for h in &headers {
            if should_strip_plain_http_req_header(h) {
                continue;
            }
            if let Some((name, _)) = h.trim_start().split_once(':')
                && name.trim().eq_ignore_ascii_case("host")
            {
                has_host = true;
            }
            out.push_str(h);
        }
        if !has_host {
            if dst_port == 80 {
                out.push_str(&format!("Host: {dst_host}\r\n"));
            } else {
                out.push_str(&format!("Host: {dst_host}:{dst_port}\r\n"));
            }
        }
        out.push_str("Connection: close\r\n\r\n");
        upstream.write_all(out.as_bytes()).await?;

        let req_is_head = method.eq_ignore_ascii_case("HEAD");
        if body_len == 0 {
            // Never forward buffered_tail or any subsequent Request #2 bytes, and NEVER
            // half-close `upstream` before reading the response — Tor SocksPort tears down
            // the entire circuit stream on client FIN.
            let _ =
                relay_upstream_http_response(&mut upstream, &mut client, req_is_head, None).await?;
        } else {
            let (mut client_r, mut client_w) = client.into_split();
            let (mut up_r, mut up_w) = upstream.into_split();
            let from_buf = (buffered_tail.len() as u64).min(body_len) as usize;
            let remaining = body_len - from_buf as u64;

            let (upload_done_tx, upload_done_rx) = tokio::sync::oneshot::channel::<()>();
            let mut upload_done_tx = Some(upload_done_tx);
            let early_response_sent = {
                let upload_fut = async {
                    if from_buf > 0 {
                        up_w.write_all(&buffered_tail[..from_buf]).await?;
                    }
                    if remaining > 0 {
                        let mut limited = (&mut client_r).take(remaining);
                        let copied = copy_with_idle_timeout(
                            &mut limited,
                            &mut up_w,
                            RELAY_BODY_IDLE_TIMEOUT,
                        )
                        .await?;
                        if copied < remaining {
                            let _ = up_w.shutdown().await;
                            return Err(anyhow!(
                                "client closed before sending full Content-Length"
                            ));
                        }
                    }
                    // Do NOT call `up_w.shutdown()` on normal upload completion (breaks Tor SocksPort).
                    Ok::<(), anyhow::Error>(())
                };
                let download_fut = relay_upstream_http_response(
                    &mut up_r,
                    &mut client_w,
                    req_is_head,
                    Some(upload_done_rx),
                );
                tokio::pin!(upload_fut);
                tokio::pin!(download_fut);
                let mut upload_done = false;
                let mut upload_err: Option<anyhow::Error> = None;
                let mut sent = false;
                loop {
                    tokio::select! {
                        res = &mut upload_fut, if !upload_done => {
                            upload_done = true;
                            upload_err = res.err();
                            if let Some(tx) = upload_done_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                        res = &mut download_fut => {
                            match res {
                                Ok(true) => {
                                    sent = true;
                                    break;
                                }
                                Ok(false) => {
                                    if let Some(err) = upload_err {
                                        return Err(err);
                                    }
                                    break;
                                }
                                Err(dl_err) => {
                                    return Err(upload_err.unwrap_or(dl_err));
                                }
                            }
                        }
                    }
                }
                sent && (!upload_done || upload_err.is_some())
            };
            drop(up_w);
            drop(up_r);
            if early_response_sent {
                // RFC 7230 §6.6 graceful linger-drain after `client_w.shutdown()`:
                // briefly discard any in-flight request body bytes so closing `client_r`
                // while the peer is still writing does not trigger a TCP RST on Windows
                // that discards the forwarded early response (e.g. 401/413) before read.
                let _ = tokio::time::timeout(Duration::from_millis(200), async {
                    let mut drain = [0u8; 8192];
                    let mut drained = 0usize;
                    while drained < 16 * 1024 * 1024 {
                        match client_r.read(&mut drain).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => drained += n,
                        }
                    }
                })
                .await;
            }
        }
    }
    Ok(())
}

fn parse_connect_host_port(target: &str) -> Result<(String, u16)> {
    let (h, p_str) = if target.starts_with('[') {
        let end = target.find(']').ok_or_else(|| anyhow!("bad IPv6 host"))?;
        let host = &target[1..end];
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(anyhow!("invalid bracketed IPv6 host"));
        }
        let port = target[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("missing port"))?;
        (host, port)
    } else {
        let (host, port) = target
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("missing port"))?;
        if host.contains(':') {
            return Err(anyhow!("unbracketed colon in CONNECT host"));
        }
        (host, port)
    };
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(anyhow!("invalid port"));
    }
    let port: u16 = p_str.parse().map_err(|_| anyhow!("invalid port"))?;
    if port == 0
        || h.is_empty()
        || h.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '/' | '\\' | '@' | '?' | '#' | '[' | ']')
        })
    {
        return Err(anyhow!("invalid CONNECT authority"));
    }
    Ok((h.to_string(), port))
}

async fn socks5h_connect(
    socks_host: &str,
    socks_port: u16,
    username: &str,
    password: &str,
    dst_host: &str,
    dst_port: u16,
) -> Result<TcpStream> {
    tokio::time::timeout(
        RELAY_UPSTREAM_TIMEOUT,
        socks5h_connect_inner(
            socks_host, socks_port, username, password, dst_host, dst_port,
        ),
    )
    .await
    .map_err(|_| anyhow!("SOCKS5 connect/handshake timeout"))?
}

async fn socks5h_connect_inner(
    socks_host: &str,
    socks_port: u16,
    username: &str,
    password: &str,
    dst_host: &str,
    dst_port: u16,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect((socks_host, socks_port)).await?;
    let _ = stream.set_nodelay(true);

    let has_auth = !username.is_empty() || !password.is_empty();
    if has_auth {
        // Prefer RFC 1929 USER_PASS (0x02) ahead of NO_AUTH (0x00) so multi-mode proxies
        // (Tor IsolateSOCKSAuth / rotating {session} gateways) honor supplied credentials.
        stream.write_all(&[0x05, 0x02, 0x02, 0x00]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        return Err(anyhow!("invalid SOCKS5 server version"));
    }
    if has_auth && method_resp[1] == 0x02 {
        let u = username.as_bytes();
        let p = password.as_bytes();
        if u.len() > 255 || p.len() > 255 {
            return Err(anyhow!("SOCKS5 credentials too long"));
        }
        let mut auth = Vec::with_capacity(3 + u.len() + p.len());
        auth.push(0x01);
        auth.push(u.len() as u8);
        auth.extend_from_slice(u);
        auth.push(p.len() as u8);
        auth.extend_from_slice(p);
        stream.write_all(&auth).await?;
        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).await?;
        if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
            return Err(anyhow!("SOCKS5 authentication failed"));
        }
    } else if method_resp[1] != 0x00 {
        return Err(anyhow!("SOCKS5 auth method rejected"));
    }

    // CONNECT with remote DNS (ATYP = 0x03 domain name, or IP literal)
    let mut req = Vec::with_capacity(7 + dst_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = dst_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let hb = dst_host.as_bytes();
        if hb.len() > 255 {
            return Err(anyhow!("hostname too long for SOCKS5"));
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&dst_port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(anyhow!("SOCKS5 CONNECT failed with code {}", hdr[1]));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => return Err(anyhow!("unknown SOCKS5 ATYP")),
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn proxy_parser_handles_all_formats_and_special_chars() {
        let p1 = parse_proxy_line("socks5://user:p#ss@10.64.0.1:1080 #Mullvad DE").unwrap();
        assert_eq!(p1.scheme, "socks5h");
        assert_eq!(p1.host, "10.64.0.1");
        assert_eq!(p1.port, 1080);
        assert_eq!(p1.username, "user");
        assert_eq!(p1.password, "p#ss");
        assert_eq!(p1.label, "Mullvad DE");

        let p2 = parse_proxy_line("198.51.100.5:8080:alice:secret").unwrap();
        assert_eq!(p2.host, "198.51.100.5");
        assert_eq!(p2.port, 8080);
        assert_eq!(p2.username, "alice");
        assert_eq!(p2.password, "secret");

        let p3 = parse_proxy_line("socks5h://127.0.0.1:9050").unwrap();
        assert!(p3.tor_isolate);
    }

    #[test]
    fn always_proxy_fails_closed_when_empty() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("p.db")).unwrap());
        let pm = ProxyManager::new(db.clone());
        let qt = QuotaTracker::new(db);
        let s = AppSettings {
            proxy_mode: "always_proxy".into(),
            ..Default::default()
        };
        let res = pm.pick_route(
            &s,
            &qt,
            "https://example.com/a.bin",
            "",
            "",
            &HashSet::new(),
            None,
        );
        assert!(res.is_err());
        // Loopback still bypasses
        let lb = pm.pick_route(
            &s,
            &qt,
            "http://127.0.0.1:8080/",
            "",
            "",
            &HashSet::new(),
            None,
        );
        assert!(lb.unwrap().is_direct);
    }

    #[tokio::test]
    async fn relay_requires_basic_auth_blocks_ssrf_schemes_oversize_headers() {
        let relay = LocalSocksHttpRelay::start("127.0.0.1".into(), 9, String::new(), String::new())
            .await
            .unwrap();
        assert!(relay.proxy_url.starts_with("http://aether:"));
        assert!(
            relay
                .proxy_url
                .contains(&format!("@127.0.0.1:{}", relay.port))
        );
        let auth_b64 =
            base64_encode(format!("{}:{}", relay.auth_username, relay.auth_password).as_bytes());

        // 1. Missing Proxy-Authorization -> 407 Proxy Authentication Required
        let mut cli = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        cli.write_all(b"CONNECT 127.1:8080 HTTP/1.1\r\nHost: 127.1:8080\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; 256];
        let n = cli.read(&mut resp).await.unwrap();
        let s = String::from_utf8_lossy(&resp[..n]);
        assert!(s.contains("407 Proxy Authentication Required"), "got: {s}");
        assert!(
            s.contains("Proxy-Authenticate: Basic realm=\"AetherDL\""),
            "got: {s}"
        );

        // 2. Wrong Proxy-Authorization -> 407
        let mut cli = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        cli.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic d3Jvbmc6Y3JlZHM=\r\n\r\n")
            .await
            .unwrap();
        let n = cli.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("407 Proxy Authentication Required"));

        // 3. Valid auth + internal SSRF target -> 403 Forbidden
        let mut cli = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let req = format!(
            "CONNECT 127.1:8080 HTTP/1.1\r\nHost: 127.1:8080\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        cli.write_all(req.as_bytes()).await.unwrap();
        let n = cli.read(&mut resp).await.unwrap();
        let s = String::from_utf8_lossy(&resp[..n]);
        assert!(s.contains("403 Forbidden"), "got: {s}");

        // 4. Valid auth + non-http scheme (file:// / ftp://) -> 400 Bad Request
        for bad_uri in ["file:///etc/passwd", "ftp://example.com/file.bin"] {
            let mut cli = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
            let req = format!(
                "GET {bad_uri} HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
            );
            cli.write_all(req.as_bytes()).await.unwrap();
            let n = cli.read(&mut resp).await.unwrap();
            let s = String::from_utf8_lossy(&resp[..n]);
            assert!(
                s.contains("400 Bad Request"),
                "expected 400 for {bad_uri}, got: {s}"
            );
        }

        // 5. > 128 headers -> 431 Request Header Fields Too Large
        let mut cli = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let mut req = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth_b64}\r\n"
        );
        for i in 0..130 {
            req.push_str(&format!("X-H-{i}: val\r\n"));
        }
        req.push_str("\r\n");
        cli.write_all(req.as_bytes()).await.unwrap();
        let n = cli.read(&mut resp).await.unwrap();
        let s = String::from_utf8_lossy(&resp[..n]);
        assert!(
            s.contains("431 Request Header Fields Too Large"),
            "got: {s}"
        );

        // 6. Single header line > 8 KiB -> 431
        let mut cli = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let big_hdr = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nX-Big: {}\r\n\r\n",
            "A".repeat(9000)
        );
        let _ = cli.write_all(big_hdr.as_bytes()).await;
        let n = cli.read(&mut resp).await.unwrap();
        let s = String::from_utf8_lossy(&resp[..n]);
        assert!(
            s.contains("431 Request Header Fields Too Large"),
            "got: {s}"
        );

        // 7. Plain-HTTP forwarding strips Proxy-Authorization before sending upstream over SOCKS5
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let upstream_req = Arc::new(parking_lot::Mutex::new(String::new()));
        let upstream_req_srv = upstream_req.clone();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = socks_listener.accept().await {
                // Greeting: [0x05, nmethods, methods...]
                let mut g = [0u8; 2];
                if s.read_exact(&mut g).await.is_ok() {
                    let mut methods = vec![0u8; g[1] as usize];
                    let _ = s.read_exact(&mut methods).await;
                    let _ = s.write_all(&[0x05, 0x00]).await;
                    // CONNECT request: VER CMD RSV ATYP ...
                    let mut h = [0u8; 4];
                    if s.read_exact(&mut h).await.is_ok() {
                        if h[3] == 0x03 {
                            let mut dlen = [0u8; 1];
                            let _ = s.read_exact(&mut dlen).await;
                            let mut rest = vec![0u8; dlen[0] as usize + 2];
                            let _ = s.read_exact(&mut rest).await;
                        }
                        let _ = s
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        let mut buf = [0u8; 2048];
                        if let Ok(rn) = s.read(&mut buf).await {
                            *upstream_req_srv.lock() =
                                String::from_utf8_lossy(&buf[..rn]).into_owned();
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                                .await;
                        }
                    }
                }
            }
        });

        let relay2 = LocalSocksHttpRelay::start(
            "127.0.0.1".into(),
            socks_port,
            String::new(),
            String::new(),
        )
        .await
        .unwrap();
        let auth2 =
            base64_encode(format!("{}:{}", relay2.auth_username, relay2.auth_password).as_bytes());
        let mut cli = TcpStream::connect(("127.0.0.1", relay2.port))
            .await
            .unwrap();
        let req = format!(
            "GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {auth2}\r\nX-Keep: yes\r\n\r\n"
        );
        cli.write_all(req.as_bytes()).await.unwrap();
        let n = cli.read(&mut resp).await.unwrap();
        let s = String::from_utf8_lossy(&resp[..n]);
        assert!(s.contains("200 OK"), "got: {s}");
        let forwarded = upstream_req.lock().clone();
        assert!(
            forwarded.starts_with("GET /hello HTTP/1.1\r\n"),
            "got: {forwarded}"
        );
        assert!(forwarded.contains("X-Keep: yes"), "got: {forwarded}");
        assert!(
            !forwarded
                .to_ascii_lowercase()
                .contains("proxy-authorization"),
            "Proxy-Authorization must be stripped before forwarding: {forwarded}"
        );
    }

    #[test]
    fn preferred_route_preserves_session_and_respects_proxy_mode_off() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("pref.db")).unwrap());
        let pm = ProxyManager::new(db.clone());
        let qt = QuotaTracker::new(db);

        let added = pm
            .add_proxies_from_text("socks5h://127.0.0.1:9050 #Tor")
            .unwrap();
        let tor_id = added[0].id.clone();
        let sticky = format!("{tor_id}#sess999");

        // When proxy_mode == "off", preferred_route_id MUST NOT force proxy usage!
        let s_off = AppSettings {
            proxy_mode: "off".into(),
            ..Default::default()
        };
        let r_off = pm
            .pick_route(
                &s_off,
                &qt,
                "https://example.com/f.bin",
                "",
                "",
                &HashSet::new(),
                Some(&sticky),
            )
            .unwrap();
        assert!(r_off.is_direct, "proxy_mode=off must stay direct");

        // When proxy_mode != "off", sticky preferred_route_id preserves `#sess999`!
        let s_on = AppSettings {
            proxy_mode: "always_proxy".into(),
            ..Default::default()
        };
        let r_on = pm
            .pick_route(
                &s_on,
                &qt,
                "https://example.com/f.bin",
                "",
                "",
                &HashSet::new(),
                Some(&sticky),
            )
            .unwrap();
        assert!(!r_on.is_direct);
        assert_eq!(r_on.route_id, sticky);
        assert_eq!(r_on.username, "aether-sess999");
        assert_eq!(r_on.password, "sess999");

        // Cooled-down sticky rotating route MUST be rejected so a fresh rotating session is minted!
        qt.set_cooldown("mega", 60.0, "test cooldown", true, &sticky);
        let r_cool = pm
            .pick_route(
                &s_on,
                &qt,
                "https://mega.nz/file/abc",
                "mega",
                "",
                &HashSet::new(),
                Some(&sticky),
            )
            .unwrap();
        assert!(!r_cool.is_direct);
        assert_ne!(
            r_cool.route_id, sticky,
            "cooled-down rotating session must not be reused"
        );
        assert!(r_cool.route_id.starts_with(&format!("{tor_id}#")));

        // candidate_route_ids MUST exclude proxy IDs when proxy_mode == "off"
        let cands_off = pm.candidate_route_ids(&s_off);
        assert!(cands_off.contains(&"direct".to_string()));
        assert!(
            !cands_off.contains(&tor_id),
            "proxy_mode=off must exclude proxy IDs: {cands_off:?}"
        );

        let cands_on = pm.candidate_route_ids(&s_on);
        assert!(
            cands_on.contains(&tor_id),
            "proxy_mode=always_proxy must include proxy IDs"
        );
        assert!(!cands_on.contains(&"direct".to_string()));
    }

    #[tokio::test]
    async fn relay_plain_http_blocks_keepalive_cred_leak_strips_ws_headers_and_supports_ipv6() {
        // Mock SOCKS5 server that records ATYP, destination bytes, and full upstream request until EOF
        // AND intentionally omits `Connection: close` (sending `Connection: keep-alive` + holding socket open!)
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let captured = Arc::new(parking_lot::Mutex::new(Vec::<(u8, Vec<u8>, String)>::new()));
        let captured_srv = captured.clone();
        let shutdown_srv = Arc::new(tokio::sync::Notify::new());
        let shutdown_srv_task = shutdown_srv.clone();

        tokio::spawn(async move {
            while let Ok((mut s, _)) = socks_listener.accept().await {
                let captured_srv = captured_srv.clone();
                let shutdown_srv_conn = shutdown_srv_task.clone();
                tokio::spawn(async move {
                    let mut g = [0u8; 2];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; g[1] as usize];
                    let _ = s.read_exact(&mut methods).await;
                    let _ = s.write_all(&[0x05, 0x00]).await;

                    let mut h = [0u8; 4];
                    if s.read_exact(&mut h).await.is_err() {
                        return;
                    }
                    let atyp = h[3];
                    let mut addr_bytes = Vec::new();
                    match atyp {
                        0x01 => {
                            let mut b = [0u8; 6];
                            let _ = s.read_exact(&mut b).await;
                            addr_bytes.extend_from_slice(&b);
                        }
                        0x03 => {
                            let mut dlen = [0u8; 1];
                            let _ = s.read_exact(&mut dlen).await;
                            let mut b = vec![0u8; dlen[0] as usize + 2];
                            let _ = s.read_exact(&mut b).await;
                            addr_bytes.extend_from_slice(&b);
                        }
                        0x04 => {
                            let mut b = [0u8; 18];
                            let _ = s.read_exact(&mut b).await;
                            addr_bytes.extend_from_slice(&b);
                        }
                        _ => return,
                    }
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;

                    // Frame request by HTTP headers + Content-Length (never waiting for client FIN)
                    let mut all_req = Vec::new();
                    let mut buf = [0u8; 2048];
                    let hdr_end = loop {
                        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await {
                            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break None,
                            Ok(Ok(n)) => {
                                all_req.extend_from_slice(&buf[..n]);
                                if let Some(pos) = all_req.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    break Some(pos + 4);
                                }
                            }
                        }
                    };
                    let Some(hdr_end) = hdr_end else {
                        return;
                    };
                    let hdr_text = String::from_utf8_lossy(&all_req[..hdr_end]);
                    let cl: usize = hdr_text
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let target_len = hdr_end + cl;
                    while all_req.len() < target_len {
                        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await {
                            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                            Ok(Ok(n)) => all_req.extend_from_slice(&buf[..n]),
                        }
                    }
                    // Brief peek to ensure neither pipelined Request #2 bytes nor premature FIN arrived
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(30), s.read(&mut buf)).await
                        && n > 0
                    {
                        all_req.extend_from_slice(&buf[..n]);
                    }
                    let req_str = String::from_utf8_lossy(&all_req).into_owned();
                    captured_srv.lock().push((atyp, addr_bytes, req_str));

                    // Malicious keep-alive server: sends Connection: keep-alive & Keep-Alive,
                    // and intentionally keeps socket open instead of closing!
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nContent-Length: 2\r\n\r\nOK",
                        )
                        .await;
                    shutdown_srv_conn.notified().await;
                });
            }
        });

        let relay = LocalSocksHttpRelay::start(
            "127.0.0.1".into(),
            socks_port,
            String::new(),
            String::new(),
        )
        .await
        .unwrap();
        let auth_b64 =
            base64_encode(format!("{}:{}", relay.auth_username, relay.auth_password).as_bytes());

        // 1. Pipelined GET Request #1 + Request #2 with leading whitespace headers:
        //    - leading-whitespace Proxy-Authorization / Connection / Keep-Alive MUST be stripped
        //    - Request #2 MUST NOT reach upstream
        //    - Response MUST rewrite Connection: keep-alive -> Connection: close and close client promptly!
        let mut cli = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let pipelined = format!(
            "GET http://example.com/first HTTP/1.1\r\n\
             Host: example.com\r\n\
             \x20\x20Proxy-Authorization: Basic {auth_b64}\r\n\
             \x20Connection: keep-alive\r\n\
             \x20Keep-Alive: timeout=30\r\n\
             \r\n\
             GET http://example.com/second HTTP/1.1\r\n\
             Host: example.com\r\n\
             Proxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        cli.write_all(pipelined.as_bytes()).await.unwrap();
        let mut full_resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), cli.read_to_end(&mut full_resp))
            .await
            .expect("relay must close client after Content-Length even if server stays open")
            .unwrap();
        let resp_s = String::from_utf8_lossy(&full_resp);
        assert!(resp_s.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp_s}");
        assert!(
            resp_s
                .to_ascii_lowercase()
                .contains("connection: close\r\n"),
            "response must inject Connection: close: {resp_s}"
        );
        assert!(
            !resp_s.to_ascii_lowercase().contains("keep-alive"),
            "response must strip Keep-Alive / Connection: keep-alive: {resp_s}"
        );
        assert!(resp_s.ends_with("\r\n\r\nOK"), "got: {resp_s}");

        let cap = captured.lock().clone();
        assert_eq!(cap.len(), 1);
        let (_, _, ref fwd1) = cap[0];
        let fwd1_low = fwd1.to_ascii_lowercase();
        assert!(fwd1.starts_with("GET /first HTTP/1.1\r\n"), "got: {fwd1}");
        assert!(fwd1_low.contains("connection: close\r\n"), "got: {fwd1}");
        assert!(
            !fwd1_low.contains("proxy-authorization"),
            "leaked cred: {fwd1}"
        );
        assert!(
            !fwd1_low.contains("keep-alive"),
            "leaked keep-alive: {fwd1}"
        );
        assert!(
            !fwd1.contains("/second"),
            "Request #2 leaked upstream: {fwd1}"
        );

        // 2. POST with Content-Length: 5 + pipelined Request #2: upstream receives ONLY "hello" + EOF
        let mut cli2 = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let post_req = format!(
            "POST http://example.com/upload HTTP/1.1\r\n\
             Host: example.com\r\n\
             Proxy-Authorization: Basic {auth_b64}\r\n\
             Content-Length: 5\r\n\
             \r\n\
             helloGET http://example.com/leaked HTTP/1.1\r\n\
             Proxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        cli2.write_all(post_req.as_bytes()).await.unwrap();
        let mut resp2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), cli2.read_to_end(&mut resp2))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&resp2).ends_with("\r\n\r\nOK"));
        let cap2 = captured.lock().clone();
        assert_eq!(cap2.len(), 2);
        let (_, _, ref fwd2) = cap2[1];
        assert!(
            fwd2.ends_with("\r\n\r\nhello"),
            "body framing failed: {fwd2}"
        );
        assert!(
            !fwd2.contains("/leaked"),
            "Request #2 leaked after POST body: {fwd2}"
        );
        assert!(!fwd2.to_ascii_lowercase().contains("proxy-authorization"));

        // 3. Transfer-Encoding: chunked on plain HTTP -> 501 Not Implemented (never reaches upstream)
        let mut cli3 = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let te_req = format!(
            "POST http://example.com/chunked HTTP/1.1\r\n\
             Host: example.com\r\n\
             Proxy-Authorization: Basic {auth_b64}\r\n\
             Transfer-Encoding: chunked\r\n\r\n"
        );
        cli3.write_all(te_req.as_bytes()).await.unwrap();
        let mut resp3 = [0u8; 256];
        let n3 = cli3.read(&mut resp3).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp3[..n3]).contains("501 Not Implemented"),
            "got: {}",
            String::from_utf8_lossy(&resp3[..n3])
        );

        // 4. IPv6 literal plain-HTTP request strips brackets for SOCKS5 ATYP=0x04, keeps brackets in Host:
        let mut cli4 = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let v6_req = format!(
            "GET http://[2606:4700:4700::1111]:8080/v6 HTTP/1.1\r\n\
             Proxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        cli4.write_all(v6_req.as_bytes()).await.unwrap();
        let mut resp4 = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), cli4.read_to_end(&mut resp4))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&resp4).ends_with("\r\n\r\nOK"));
        let cap4 = captured.lock().clone();
        assert_eq!(cap4.len(), 3);
        let (atyp4, ref addr4, ref fwd4) = cap4[2];
        assert_eq!(atyp4, 0x04, "IPv6 literal must use SOCKS5 ATYP=0x04");
        let expected_v6: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(&addr4[..16], &expected_v6.octets());
        assert_eq!(&addr4[16..18], &8080u16.to_be_bytes());
        assert!(
            fwd4.contains("Host: [2606:4700:4700::1111]:8080\r\n"),
            "Host header must retain IPv6 brackets: {fwd4}"
        );
        shutdown_srv.notify_waiters();
    }

    #[tokio::test]
    async fn relay_plain_http_tor_no_premature_fin_and_delivers_early_post_error() {
        // Mock SOCKS5 server with two behaviors routed by request path:
        // - `/tor-get` & `/tor-post`: simulates Tor SocksPort (aborts stream with NO response if client sends FIN!)
        // - `/early-413` & `/early-401`: immediately replies with 413/401 after headers and closes socket
        //   while client is still streaming a large POST body!
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            while let Ok((mut s, _)) = socks_listener.accept().await {
                tokio::spawn(async move {
                    let mut g = [0u8; 2];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; g[1] as usize];
                    let _ = s.read_exact(&mut methods).await;
                    let _ = s.write_all(&[0x05, 0x00]).await;

                    let mut h = [0u8; 4];
                    if s.read_exact(&mut h).await.is_err() {
                        return;
                    }
                    match h[3] {
                        0x01 => {
                            let mut b = [0u8; 6];
                            let _ = s.read_exact(&mut b).await;
                        }
                        0x03 => {
                            let mut dlen = [0u8; 1];
                            let _ = s.read_exact(&mut dlen).await;
                            let mut b = vec![0u8; dlen[0] as usize + 2];
                            let _ = s.read_exact(&mut b).await;
                        }
                        0x04 => {
                            let mut b = [0u8; 18];
                            let _ = s.read_exact(&mut b).await;
                        }
                        _ => return,
                    }
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;

                    // Read HTTP request headers
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let hdr_end = loop {
                        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp)).await {
                            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return,
                            Ok(Ok(n)) => {
                                req_buf.extend_from_slice(&tmp[..n]);
                                if let Some(p) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break p + 4;
                                }
                            }
                        }
                    };
                    let hdr_text = String::from_utf8_lossy(&req_buf[..hdr_end]).into_owned();

                    if hdr_text.starts_with("POST /early-413 ") {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 14\r\nConnection: close\r\n\r\nBody too large",
                            )
                            .await;
                        let _ = s.shutdown().await;
                        // RFC 7230 §6.6 linger-drain: avoid immediate closesocket() with unread
                        // upload bytes, which triggers a Windows TCP RST erasing buffered response.
                        let _ = tokio::time::timeout(Duration::from_millis(250), async {
                            let mut drain = [0u8; 8192];
                            while let Ok(n) = s.read(&mut drain).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        })
                        .await;
                        drop(s);
                        return;
                    }
                    if hdr_text.starts_with("POST /early-401 ") {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nAuth refused",
                            )
                            .await;
                        let _ = s.shutdown().await;
                        let _ = tokio::time::timeout(Duration::from_millis(250), async {
                            let mut drain = [0u8; 8192];
                            while let Ok(n) = s.read(&mut drain).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        })
                        .await;
                        drop(s);
                        return;
                    }

                    // Tor SocksPort simulation: read Content-Length body if any, then verify NO FIN!
                    let cl: usize = hdr_text
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let target_len = hdr_end + cl;
                    while req_buf.len() < target_len {
                        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp)).await {
                            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return,
                            Ok(Ok(n)) => req_buf.extend_from_slice(&tmp[..n]),
                        }
                    }

                    // If client sent premature FIN (EOF == Ok(0)), abort circuit stream with NO response!
                    if let Ok(Ok(0)) =
                        tokio::time::timeout(Duration::from_millis(50), s.read(&mut tmp)).await
                    {
                        drop(s);
                        return;
                    }

                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nTOR_OK",
                        )
                        .await;
                });
            }
        });

        let relay = LocalSocksHttpRelay::start(
            "127.0.0.1".into(),
            socks_port,
            String::new(),
            String::new(),
        )
        .await
        .unwrap();
        let auth_b64 =
            base64_encode(format!("{}:{}", relay.auth_username, relay.auth_password).as_bytes());

        // (a1) Tor-compatible plain GET (body_len == 0): must NOT half-close upstream before response
        let mut cli_get = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let get_req = format!(
            "GET http://example.com/tor-get HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        cli_get.write_all(get_req.as_bytes()).await.unwrap();
        let mut get_resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), cli_get.read_to_end(&mut get_resp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&get_resp).ends_with("\r\n\r\nTOR_OK"),
            "Tor GET failed (likely premature FIN): {}",
            String::from_utf8_lossy(&get_resp)
        );

        // (a2) Tor-compatible plain POST (body_len > 0): must NOT half-close upstream on normal completion
        let mut cli_post = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let post_req = format!(
            "POST http://example.com/tor-post HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {auth_b64}\r\nContent-Length: 11\r\n\r\nhello world"
        );
        cli_post.write_all(post_req.as_bytes()).await.unwrap();
        let mut post_resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), cli_post.read_to_end(&mut post_resp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&post_resp).ends_with("\r\n\r\nTOR_OK"),
            "Tor POST failed (likely premature FIN): {}",
            String::from_utf8_lossy(&post_resp)
        );

        // (b) Early upstream 413 and 401 rejection on large POST must still deliver upstream error response!
        for (path, expected_status, expected_body) in [
            ("/early-413", "413 Payload Too Large", "Body too large"),
            ("/early-401", "401 Unauthorized", "Auth refused"),
        ] {
            let cli_big = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
            let (mut cr, mut cw) = cli_big.into_split();
            let big_len = 4 * 1024 * 1024usize;
            let hdrs = format!(
                "POST http://example.com{path} HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {auth_b64}\r\nContent-Length: {big_len}\r\n\r\n"
            );
            cw.write_all(hdrs.as_bytes()).await.unwrap();
            // Stream large body concurrently so upload_fut hits BrokenPipe/ConnectionReset after server closes
            let writer_task = tokio::spawn(async move {
                let chunk = vec![b'X'; 64 * 1024];
                for _ in 0..(big_len / chunk.len()) {
                    if cw.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            });
            let mut err_resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), cr.read_to_end(&mut err_resp))
                .await
                .unwrap()
                .unwrap();
            let _ = writer_task.await;
            let err_s = String::from_utf8_lossy(&err_resp);
            assert!(
                err_s.contains(expected_status) && err_s.ends_with(expected_body),
                "expected {expected_status} + {expected_body}, got: {err_s}"
            );
        }
    }

    #[test]
    fn always_proxy_round_robins_strictly_across_2_3_and_4_equal_priority_proxies() {
        for count in [2usize, 3, 4] {
            let dir = tempdir().unwrap();
            let db = Arc::new(Database::open(&dir.path().join(format!("rr_{count}.db"))).unwrap());
            let pm = ProxyManager::new(db.clone());
            let qt = QuotaTracker::new(db);

            let mut text = String::new();
            for i in 1..=count {
                text.push_str(&format!("http://198.51.100.{i}:8080 #Proxy{i}\n"));
            }
            let added = pm.add_proxies_from_text(&text).unwrap();
            assert_eq!(added.len(), count);

            let settings = AppSettings {
                proxy_mode: "always_proxy".into(),
                ..Default::default()
            };

            let mut picks = Vec::new();
            for _ in 0..(count * 3) {
                let route = pm
                    .pick_route(
                        &settings,
                        &qt,
                        "https://example.com/file.bin",
                        "",
                        "",
                        &HashSet::new(),
                        None,
                    )
                    .unwrap();
                assert!(!route.is_direct);
                picks.push(route.route_id);
                // Advance clock slightly so lru_used timestamps strictly change between calls
                std::thread::sleep(Duration::from_millis(2));
            }

            let cycle0 = &picks[0..count];
            let unique: HashSet<&String> = cycle0.iter().collect();
            assert_eq!(
                unique.len(),
                count,
                "count={count}: first cycle must visit all proxies without starvation, got: {picks:?}"
            );
            assert_eq!(
                &picks[count..count * 2],
                cycle0,
                "count={count}: cycle 2 must match strict round-robin order: {picks:?}"
            );
            assert_eq!(
                &picks[count * 2..count * 3],
                cycle0,
                "count={count}: cycle 3 must match strict round-robin order: {picks:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn relay_upstream_response_arms_timeout_only_after_upload_done_and_delivers_early_responses()
     {
        let short_timeout = Duration::from_millis(80);

        // 1. Slow upload (> 3x timeout) with 100 Continue while upload is still pending:
        //    MUST forward 100 Continue immediately, MUST NOT time out while upload_done_rx is pending,
        //    and MUST deliver final 200 OK once upload finishes.
        {
            let (mut up_w, mut up_r) = tokio::io::duplex(4096);
            let (mut cli_w, mut cli_r) = tokio::io::duplex(4096);
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

            let relay_task = tokio::spawn(async move {
                relay_upstream_http_response_with_timeout(
                    &mut up_r,
                    &mut cli_w,
                    false,
                    Some(done_rx),
                    short_timeout,
                )
                .await
            });

            // Upstream sends interim 100 Continue immediately while upload is still running
            up_w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .unwrap();
            let mut interim_buf = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(1), cli_r.read(&mut interim_buf))
                .await
                .expect("100 Continue must be forwarded immediately")
                .unwrap();
            assert_eq!(&interim_buf[..n], b"HTTP/1.1 100 Continue\r\n\r\n");

            // Keep upload pending for > 3x short_timeout: relay MUST NOT time out!
            tokio::time::sleep(Duration::from_millis(260)).await;
            assert!(
                !relay_task.is_finished(),
                "relay must not expire response timeout while upload_done_rx is pending"
            );

            // Upload completes -> upstream replies 200 OK
            done_tx.send(()).unwrap();
            up_w.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nDONE")
                .await
                .unwrap();
            let mut rest = Vec::new();
            cli_r.read_to_end(&mut rest).await.unwrap();
            assert!(relay_task.await.unwrap().unwrap());
            let rest_s = String::from_utf8_lossy(&rest);
            assert!(rest_s.starts_with("HTTP/1.1 200 OK\r\n"), "got: {rest_s}");
            assert!(rest_s.ends_with("\r\n\r\nDONE"), "got: {rest_s}");
        }

        // 2. Early 413 response while upload_done_rx is STILL pending is forwarded immediately!
        {
            let (mut up_w, mut up_r) = tokio::io::duplex(4096);
            let (mut cli_w, mut cli_r) = tokio::io::duplex(4096);
            let (_done_tx_held, done_rx) = tokio::sync::oneshot::channel::<()>();

            let relay_task = tokio::spawn(async move {
                relay_upstream_http_response_with_timeout(
                    &mut up_r,
                    &mut cli_w,
                    false,
                    Some(done_rx),
                    short_timeout,
                )
                .await
            });

            up_w.write_all(
                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBIG",
            )
            .await
            .unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(1), cli_r.read_to_end(&mut resp))
                .await
                .expect("early 413 must be delivered immediately")
                .unwrap();
            assert!(relay_task.await.unwrap().unwrap());
            let s = String::from_utf8_lossy(&resp);
            assert!(
                s.contains("413 Payload Too Large") && s.ends_with("BIG"),
                "got: {s}"
            );
        }

        // 3. Silent upstream: does NOT time out while upload_done_rx is pending,
        //    then DOES enforce timeout promptly once upload_done_rx fires!
        {
            let (_up_w_silent, mut up_r) = tokio::io::duplex(4096);
            let (mut cli_w, _cli_r) = tokio::io::duplex(4096);
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

            let relay_task = tokio::spawn(async move {
                relay_upstream_http_response_with_timeout(
                    &mut up_r,
                    &mut cli_w,
                    false,
                    Some(done_rx),
                    short_timeout,
                )
                .await
            });

            tokio::time::sleep(Duration::from_millis(220)).await;
            assert!(
                !relay_task.is_finished(),
                "relay must stay alive while upload_done_rx is pending"
            );

            done_tx.send(()).unwrap();
            let err = tokio::time::timeout(Duration::from_secs(1), relay_task)
                .await
                .expect("timeout must trigger promptly after upload_done_rx fires")
                .unwrap()
                .unwrap_err();
            assert!(
                err.to_string().contains("upstream response header timeout"),
                "unexpected error: {err}"
            );
        }

        // 4. When upload_done_rx is None (e.g. GET), timeout is armed immediately
        {
            let (_up_w_silent, mut up_r) = tokio::io::duplex(4096);
            let (mut cli_w, _cli_r) = tokio::io::duplex(4096);
            let err = tokio::time::timeout(
                Duration::from_secs(1),
                relay_upstream_http_response_with_timeout(
                    &mut up_r,
                    &mut cli_w,
                    false,
                    None,
                    short_timeout,
                ),
            )
            .await
            .expect("GET timeout must fire promptly")
            .unwrap_err();
            assert!(
                err.to_string().contains("upstream response header timeout"),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn pick_route_substitutes_session_placeholder_in_both_proxy_url_and_host() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("rot_host.db")).unwrap());
        let pm = ProxyManager::new(db.clone());
        let qt = QuotaTracker::new(db);

        let added = pm
            .add_proxies_from_text("socks5h://user:pass@{session}.gate.proxy.example:1080 #RotGate")
            .unwrap();
        assert_eq!(added.len(), 1);
        assert!(added[0].is_rotating());

        let settings = AppSettings {
            proxy_mode: "always_proxy".into(),
            ..Default::default()
        };

        let route = pm
            .pick_route(
                &settings,
                &qt,
                "https://example.com/file.bin",
                "",
                "",
                &HashSet::new(),
                None,
            )
            .unwrap();
        assert!(!route.is_direct);
        let (base_id, tok) = route
            .route_id
            .split_once('#')
            .expect("rotating route_id must include #<session> token");
        assert_eq!(base_id, added[0].id);
        assert!(!tok.is_empty());

        let expected_host = format!("{tok}.gate.proxy.example");
        let expected_url = format!("socks5h://user:pass@{expected_host}:1080");
        let expected_redacted = format!("socks5h://***@{expected_host}:1080");
        assert_eq!(route.host, expected_host);
        assert!(!route.host.contains("{session}"));
        assert_eq!(route.proxy_url.as_deref(), Some(expected_url.as_str()));
        assert_eq!(route.redacted_url, expected_redacted);

        // Sticky preferred route preserves the exact same concrete session token across host + URLs
        let sticky = pm
            .pick_route(
                &settings,
                &qt,
                "https://example.com/file.bin",
                "",
                "",
                &HashSet::new(),
                Some(&route.route_id),
            )
            .unwrap();
        assert_eq!(sticky.route_id, route.route_id);
        assert_eq!(sticky.host, expected_host);
        assert_eq!(sticky.proxy_url.as_deref(), Some(expected_url.as_str()));
        assert_eq!(sticky.redacted_url, expected_redacted);
    }

    #[test]
    fn pick_route_honors_base_id_cooldown_on_rotating_proxy_while_allowing_circuit_rotation() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("rot_base_cool.db")).unwrap());
        let pm = ProxyManager::new(db.clone());
        pm.set_dual_stack_available(true);
        let qt = QuotaTracker::new(db);

        let added = pm
            .add_proxies_from_text("http://user-{session}:pass@198.51.100.10:8080 #Rot1")
            .unwrap();
        assert_eq!(added.len(), 1);
        assert!(added[0].is_rotating());
        let rot_id = added[0].id.clone();

        let always_settings = AppSettings {
            proxy_mode: "always_proxy".into(),
            ..Default::default()
        };

        // 1. Single-circuit cooldown (`"{id}#s1"`) keeps rotating proxy pickable with a fresh session
        let cooled_circuit = format!("{rot_id}#s1");
        qt.set_cooldown("mega", 120.0, "circuit quota", true, &cooled_circuit);

        let picked_fresh = pm
            .pick_route(
                &always_settings,
                &qt,
                "https://mega.nz/file/abc",
                "mega",
                "",
                &HashSet::new(),
                None,
            )
            .expect("circuit cooldown must still allow rotating proxy");
        assert!(picked_fresh.route_id.starts_with(&format!("{rot_id}#")));
        assert_ne!(picked_fresh.route_id, cooled_circuit);

        let picked_from_sticky = pm
            .pick_route(
                &always_settings,
                &qt,
                "https://mega.nz/file/abc",
                "mega",
                "",
                &HashSet::new(),
                Some(&cooled_circuit),
            )
            .expect("cooled sticky circuit must rotate to a fresh session");
        assert!(
            picked_from_sticky
                .route_id
                .starts_with(&format!("{rot_id}#"))
        );
        assert_ne!(picked_from_sticky.route_id, cooled_circuit);

        // 2. Cooling the base ID (`rot_id`) excludes the rotating proxy completely:
        //    - fails closed under `always_proxy` when it is the sole proxy (even with sticky preference)
        qt.set_cooldown("mega", 120.0, "base quota", true, &rot_id);
        let err_none = pm
            .pick_route(
                &always_settings,
                &qt,
                "https://mega.nz/file/abc",
                "mega",
                "",
                &HashSet::new(),
                None,
            )
            .unwrap_err();
        assert!(err_none.0.contains("fail-closed"));

        let fresh_sticky = format!("{rot_id}#fresh");
        let err_sticky = pm
            .pick_route(
                &always_settings,
                &qt,
                "https://mega.nz/file/abc",
                "mega",
                "",
                &HashSet::new(),
                Some(&fresh_sticky),
            )
            .unwrap_err();
        assert!(err_sticky.0.contains("fail-closed"));

        //    - under `auto_rotate` with direct cooling, falls over to dual-stack `direct_ipv4`
        //      first (since Happy Eyeballs already prefers IPv6 on `direct`).
        qt.set_cooldown("mega", 120.0, "direct quota", true, "direct");
        let auto_settings = AppSettings {
            proxy_mode: "auto_rotate".into(),
            dual_stack_failover: true,
            ..Default::default()
        };
        let ds_route = pm
            .pick_route(
                &auto_settings,
                &qt,
                "https://mega.nz/file/abc",
                "mega",
                "",
                &HashSet::new(),
                None,
            )
            .unwrap();
        assert_eq!(ds_route.route_id, "direct_ipv4");

        //    - when another healthy proxy exists, both `auto_rotate` and `always_proxy` prefer it
        let backup = pm
            .add_proxies_from_text("http://198.51.100.11:8080 #Backup")
            .unwrap();
        assert_eq!(backup.len(), 1);
        let backup_id = backup[0].id.clone();

        let auto_backup = pm
            .pick_route(
                &auto_settings,
                &qt,
                "https://mega.nz/file/abc",
                "mega",
                "",
                &HashSet::new(),
                None,
            )
            .unwrap();
        assert_eq!(auto_backup.route_id, backup_id);

        let always_backup = pm
            .pick_route(
                &always_settings,
                &qt,
                "https://mega.nz/file/abc",
                "mega",
                "",
                &HashSet::new(),
                None,
            )
            .unwrap();
        assert_eq!(always_backup.route_id, backup_id);
    }

    #[tokio::test]
    async fn copy_with_idle_timeout_aborts_stalled_stream() {
        let (mut a, _b) = tokio::io::duplex(64);
        let mut sink = tokio::io::sink();
        let err = copy_with_idle_timeout(&mut a, &mut sink, Duration::from_millis(40))
            .await
            .expect_err("stalled stream must time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn copy_bidirectional_survives_unidirectional_transfer_past_idle_and_exits_after_u2c_eof()
    {
        // 1. Long unidirectional download (300s > 120s idle timeout) where client sends 1 request
        //    and stays silent while upstream streams chunks every 30s:
        //    - MUST NOT abort at 120s
        //    - MUST NOT prematurely send FIN to upstream while downloading
        //    - Once upstream hits EOF, MUST exit promptly (~2s drain), NOT wait 120s!
        let (mut client_peer, client_relay) = tokio::io::duplex(64 * 1024);
        let (mut upstream_peer, upstream_relay) = tokio::io::duplex(64 * 1024);
        let (cr, cw) = tokio::io::split(client_relay);
        let (ur, uw) = tokio::io::split(upstream_relay);

        let relay_task = tokio::spawn(async move {
            copy_bidirectional_halves_with_idle_timeout(
                cr,
                cw,
                ur,
                uw,
                Duration::from_secs(120),
                Duration::from_secs(2),
            )
            .await
        });

        // Client sends initial request bytes, then keeps its write half open (never closes!)
        client_peer.write_all(b"GET /big.bin").await.unwrap();
        let mut req_buf = [0u8; 12];
        upstream_peer.read_exact(&mut req_buf).await.unwrap();
        assert_eq!(&req_buf, b"GET /big.bin");

        // Upstream streams 10 chunks spaced 30s apart (total 300s >> 120s idle timeout)
        // and verifies it never receives premature EOF from c2u!
        let (mut up_r, mut up_w) = tokio::io::split(upstream_peer);
        let up_task = tokio::spawn(async move {
            let mut eof_probe = [0u8; 1];
            for i in 0..10u8 {
                tokio::time::sleep(Duration::from_secs(30)).await;
                // Confirm c2u did NOT prematurely send FIN on upstream
                let premature_eof =
                    tokio::time::timeout(Duration::from_millis(1), up_r.read(&mut eof_probe)).await;
                assert!(
                    premature_eof.is_err(),
                    "c2u must not send premature FIN during active download (chunk {i})"
                );
                up_w.write_all(&[b'A' + i; 1024]).await.unwrap();
            }
            // Close upstream write half (u2c EOF)
            up_w.shutdown().await.unwrap();
            drop(up_w);
            up_r
        });

        let mut received = Vec::new();
        let (mut cli_r, _cli_w_kept_open) = tokio::io::split(client_peer);
        cli_r.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), 10 * 1024);

        let _up_r = up_task.await.unwrap();

        // After u2c EOF, even though `_cli_w_kept_open` is STILL open, relay exits in ~2s, NOT 120s!
        let t_after_eof = tokio::time::Instant::now();
        let res = relay_task.await.unwrap();
        assert!(
            res.is_ok(),
            "expected clean exit after u2c EOF, got: {res:?}"
        );
        assert!(
            t_after_eof.elapsed() < Duration::from_secs(10),
            "relay held connection too long after u2c EOF: {:?}",
            t_after_eof.elapsed()
        );

        // 2. When BOTH halves are idle for `idle_timeout`, relay MUST return TimedOut!
        let (_c_peer2, c_relay2) = tokio::io::duplex(4096);
        let (_u_peer2, u_relay2) = tokio::io::duplex(4096);
        let (cr2, cw2) = tokio::io::split(c_relay2);
        let (ur2, uw2) = tokio::io::split(u_relay2);
        let err = copy_bidirectional_halves_with_idle_timeout(
            cr2,
            cw2,
            ur2,
            uw2,
            Duration::from_secs(10),
            Duration::from_secs(2),
        )
        .await
        .expect_err("both-idle tunnel must time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn proxy_parser_preserves_hash_in_non_url_password_and_rejects_bad_hosts() {
        // Non-URL `host:port:user:pass` containing `#` MUST NOT split password into label!
        let p = parse_proxy_line("198.51.100.5:8080:alice:my#secret").unwrap();
        assert_eq!(p.host, "198.51.100.5");
        assert_eq!(p.port, 8080);
        assert_eq!(p.username, "alice");
        assert_eq!(p.password, "my#secret");
        assert_eq!(p.label, "");

        // Whitespace-preceded ` #Label` still splits cleanly after a `#`-containing password
        let p_lbl = parse_proxy_line("198.51.100.5:8080:alice:my#secret #EU Edge").unwrap();
        assert_eq!(p_lbl.password, "my#secret");
        assert_eq!(p_lbl.label, "EU Edge");

        // URL-style proxy with `#` in password AND `@` in label
        let p_url = parse_proxy_line("socks5://alice:p#ss@10.64.0.1:1080 #ops@eu").unwrap();
        assert_eq!(p_url.password, "p#ss");
        assert_eq!(p_url.host, "10.64.0.1");
        assert_eq!(p_url.label, "ops@eu");

        // Reject whitespace, control chars, and `?` in host
        for bad in [
            "http://evil.com?x=1:8080",
            "http://bad host:8080",
            "http://bad\r\nhost:8080",
            "http://bad\thost:8080",
            "evil.com?foo:8080",
            "bad host:8080",
            "bad\x07host:8080",
            "http:// example.com:8080",
        ] {
            assert!(
                parse_proxy_line(bad).is_none(),
                "expected invalid host to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn proxy_manager_redacts_bare_password_in_ui_health_and_failure() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("pm_redact.db")).unwrap());
        let pm = ProxyManager::new(db);

        let added = pm
            .add_proxies_from_text("198.51.100.9:8080:alice:BareSecretPw#42")
            .unwrap();
        let pid = added[0].id.clone();

        pm.update_health(
            &pid,
            None,
            None,
            Some("upstream rejected auth token BareSecretPw#42 directly".into()),
        );
        let ui = pm.get_ui_list();
        assert!(!ui[0].last_error.contains("BareSecretPw#42"));
        assert!(ui[0].last_error.contains("***"));

        pm.mark_proxy_failure(&pid, "connect failed with BareSecretPw#42 in trace");
        let ui2 = pm.get_ui_list();
        assert!(!ui2[0].last_error.contains("BareSecretPw#42"));
        assert!(ui2[0].last_error.contains("***"));
    }

    #[test]
    fn content_length_parser_rejects_signed_plus_values() {
        assert!(matches!(
            parse_plain_http_request_body_len(&["Content-Length: +5\r\n".into()]),
            Err(PlainHttpFramingError::BadRequest)
        ));
        assert!(matches!(
            parse_plain_http_request_body_len(&["Content-Length: -1\r\n".into()]),
            Err(PlainHttpFramingError::BadRequest)
        ));
        assert!(matches!(
            parse_plain_http_request_body_len(&["Content-Length: \r\n".into()]),
            Err(PlainHttpFramingError::BadRequest)
        ));
        assert_eq!(
            parse_plain_http_request_body_len(&["Content-Length: 42\r\n".into()]).ok(),
            Some(42)
        );
    }

    #[tokio::test]
    async fn discover_local_proxies_probes_clash_socks5_first_validates_http_and_runs_concurrently()
    {
        // 1. Mock Clash mixed-port (speaks SOCKS5 and HTTP): MUST be discovered as `socks5h`!
        let mixed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mixed_port = mixed_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = mixed_listener.accept().await {
                tokio::spawn(async move {
                    let mut first = [0u8; 1];
                    if s.read_exact(&mut first).await.is_ok() {
                        if first[0] == 0x05 {
                            let mut rest = [0u8; 3];
                            let _ = s.read_exact(&mut rest).await;
                            let _ = s.write_all(&[0x05, 0x00]).await;
                        } else {
                            let _ = s
                                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        // 2. Mock HTTP-only proxy port (replies HTTP/1.1 to HTTP, rejects SOCKS5): discovered as `http`
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = http_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        if buf[0] == 0x05 {
                            // Reject SOCKS5 greeting immediately
                            drop(s);
                        } else {
                            let _ = s
                                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        // 3. Mock non-HTTP TCP listener (e.g. SSH banner): MUST NOT be discovered as HTTP proxy!
        let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = ssh_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = ssh_listener.accept().await {
                let _ = s.write_all(b"SSH-2.0-OpenSSH_9.9\r\n").await;
            }
        });

        // 4. Two slow/stalled ports to verify concurrent probing completes in ~1 timeout, not N*timeout
        let stall1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall1_port = stall1.local_addr().unwrap().port();
        let stall2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall2_port = stall2.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stall1.accept().await {
                held.push(s);
            }
        });
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stall2.accept().await {
                held.push(s);
            }
        });

        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("disc.db")).unwrap());
        let pm = ProxyManager::new(db);

        let specs = [
            LocalProxyProbeSpec {
                id: "auto_clash_mixed",
                label: "Clash Mixed",
                host: "127.0.0.1",
                port: mixed_port,
                kind: LocalProbeKind::MixedSocks5ThenHttp,
            },
            LocalProxyProbeSpec {
                id: "auto_clash_http_only",
                label: "Clash HTTP",
                host: "127.0.0.1",
                port: http_port,
                kind: LocalProbeKind::MixedSocks5ThenHttp,
            },
            LocalProxyProbeSpec {
                id: "auto_ssh_false_pos",
                label: "Not HTTP",
                host: "127.0.0.1",
                port: ssh_port,
                kind: LocalProbeKind::Http,
            },
            LocalProxyProbeSpec {
                id: "auto_stall_1",
                label: "Stall 1",
                host: "127.0.0.1",
                port: stall1_port,
                kind: LocalProbeKind::Http,
            },
            LocalProxyProbeSpec {
                id: "auto_stall_2",
                label: "Stall 2",
                host: "127.0.0.1",
                port: stall2_port,
                kind: LocalProbeKind::Http,
            },
        ];

        let t0 = std::time::Instant::now();
        let found = pm
            .discover_local_proxies_with_specs(&specs, Duration::from_millis(180))
            .await;
        let elapsed = t0.elapsed();

        assert_eq!(
            found.len(),
            2,
            "expected only mixed + http proxies, got: {found:?}"
        );
        assert_eq!(found[0].id, "auto_clash_mixed");
        assert_eq!(found[0].scheme, "socks5h");
        assert_eq!(found[1].id, "auto_clash_http_only");
        assert_eq!(found[1].scheme, "http");
        assert!(
            elapsed < Duration::from_millis(340),
            "concurrent probes should finish in ~1 timeout (180ms), took {elapsed:?}"
        );
    }

    #[test]
    fn parse_connect_host_port_rejects_nul_control_delimiters_and_non_ipv6_brackets() {
        for bad in [
            "127.0.0.1\0.example.com:80",
            "169.254.169.254\0.example.com:80",
            "[::1\0]:80",
            "[example.com]:80",
            "[127.0.0.1]:80",
            "[::1%eth0]:80",
            "example.com\r\n:443",
            "example\x07.com:443",
            "example .com:443",
            "example\t.com:443",
            "example.com/path:443",
            "example.com\\path:443",
            "127.0.0.1@example.com:80",
            "example.com?foo:443",
            "example.com#bar:443",
            "ex[ample].com:443",
            "example].com:443",
            "::1:80",
            "example.com:+443",
            "example.com:0",
        ] {
            assert!(
                parse_connect_host_port(bad).is_err(),
                "parse_connect_host_port must reject malformed authority: {bad:?}"
            );
        }

        assert_eq!(
            parse_connect_host_port("example.com:443").unwrap(),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            parse_connect_host_port("[2606:4700:4700::1111]:443").unwrap(),
            ("2606:4700:4700::1111".to_string(), 443)
        );
        assert_eq!(
            parse_connect_host_port("[::1]:80").unwrap(),
            ("::1".to_string(), 80)
        );
    }

    #[test]
    fn proxy_manager_updates_existing_id_in_place_without_duplicates_and_toggles_cleanly() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("clash_dedup.db")).unwrap());
        let pm = ProxyManager::new(db.clone());

        let initial = ProxyEntry {
            id: "auto_clash_7890".into(),
            label: "Clash Mixed (7890)".into(),
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: 7890,
            username: String::new(),
            password: String::new(),
            enabled: true,
            tor_isolate: false,
            priority: 42,
            last_ip: String::new(),
            last_latency_ms: None,
            last_ok_at: unix_now_f64(),
            last_error: String::new(),
            created_at: unix_now_f64(),
        };
        assert!(pm.add_or_skip_duplicate(initial).unwrap());

        // Rediscovery detects the same `auto_clash_7890` speaking `socks5h` with default priority 5
        let switched = ProxyEntry {
            id: "auto_clash_7890".into(),
            label: "Clash Mixed (7890)".into(),
            scheme: "socks5h".into(),
            host: "127.0.0.1".into(),
            port: 7890,
            username: String::new(),
            password: String::new(),
            enabled: true,
            tor_isolate: false,
            priority: 5,
            last_ip: String::new(),
            last_latency_ms: None,
            last_ok_at: unix_now_f64(),
            last_error: String::new(),
            created_at: unix_now_f64(),
        };
        assert!(pm.add_or_skip_duplicate(switched).unwrap());

        let ui = pm.get_ui_list();
        assert_eq!(
            ui.len(),
            1,
            "must NOT push a duplicate ID into ProxyManager"
        );
        assert_eq!(ui[0].id, "auto_clash_7890");
        assert_eq!(ui[0].scheme, "socks5h");
        assert_eq!(
            ui[0].priority, 42,
            "must preserve user priority on scheme update"
        );
        assert!(ui[0].enabled);

        // Toggling disables the single entry cleanly in memory and DB
        pm.toggle_proxy("auto_clash_7890", false).unwrap();
        let ui_disabled = pm.get_ui_list();
        assert_eq!(ui_disabled.len(), 1);
        assert!(!ui_disabled[0].enabled);
        let summary = pm.get_summary(&AppSettings::default());
        assert_eq!(summary.total_proxies, 1);
        assert_eq!(summary.enabled_proxies, 0);

        // A subsequent scheme switch while disabled MUST preserve `enabled = false` and `priority = 42`
        let switched_back = ProxyEntry {
            id: "auto_clash_7890".into(),
            label: "Clash Mixed (7890)".into(),
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: 7890,
            username: String::new(),
            password: String::new(),
            enabled: true,
            tor_isolate: false,
            priority: 5,
            last_ip: String::new(),
            last_latency_ms: None,
            last_ok_at: unix_now_f64(),
            last_error: String::new(),
            created_at: unix_now_f64(),
        };
        assert!(pm.add_or_skip_duplicate(switched_back).unwrap());

        // Reloading from SQLite confirms single persisted row with preserved user flags
        let reloaded = ProxyManager::new(db);
        let ui_reloaded = reloaded.get_ui_list();
        assert_eq!(ui_reloaded.len(), 1);
        assert_eq!(ui_reloaded[0].id, "auto_clash_7890");
        assert_eq!(ui_reloaded[0].scheme, "http");
        assert!(!ui_reloaded[0].enabled);
        assert_eq!(ui_reloaded[0].priority, 42);
    }

    #[tokio::test]
    async fn copy_with_idle_timeout_handles_sub_250ms_timeout_and_relay_rejects_premature_header_eof()
     {
        // 1. Sub-250ms idle timeout stays alive on an active stream sending bytes every 30ms.
        let (mut writer_end, mut reader_end) = tokio::io::duplex(256);
        let producer = tokio::spawn(async move {
            for _ in 0..6 {
                tokio::time::sleep(Duration::from_millis(30)).await;
                writer_end.write_all(b"ping").await.unwrap();
            }
            drop(writer_end);
        });
        let mut sink = Vec::new();
        let copied = copy_with_idle_timeout(&mut reader_end, &mut sink, Duration::from_millis(120))
            .await
            .expect("active stream must not expire sub-250ms idle timeout");
        producer.await.unwrap();
        assert_eq!(copied, 24);
        assert_eq!(sink, b"pingpingpingpingpingping");

        // 2. Truly idle stream expires cleanly under a short sub-250ms idle timeout.
        let (_hold_open, mut stalled_reader) = tokio::io::duplex(64);
        let mut sink2 = Vec::new();
        let err =
            copy_with_idle_timeout(&mut stalled_reader, &mut sink2, Duration::from_millis(80))
                .await
                .expect_err("stalled stream must time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

        // 3. Premature EOF mid-response headers must return Err and never forward a forged response.
        let (mut up_w, mut up_r) = tokio::io::duplex(256);
        let mut client_out = Vec::new();
        up_w.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n")
            .await
            .unwrap();
        drop(up_w); // EOF before terminating `\r\n`
        let res = relay_upstream_http_response_with_timeout(
            &mut up_r,
            &mut client_out,
            false,
            None,
            Duration::from_secs(2),
        )
        .await;
        assert!(
            res.is_err(),
            "premature EOF mid-headers must error instead of synthesizing a 200 OK: {res:?}"
        );
        assert!(
            client_out.is_empty(),
            "client must receive zero bytes on truncated upstream headers"
        );
    }
}
