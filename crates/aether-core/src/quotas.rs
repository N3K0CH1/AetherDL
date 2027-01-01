// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Host quota tracking, rolling byte windows, per-route cooldown management,
//! and RFC 9110 / MEGA header retry parsing across 39 mapped filehosters.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::database::Database;
use crate::models::unix_now_f64;
use crate::security::{normalize_host_dots, redact_proxy_secrets};

pub const MIN_COOLDOWN_SECONDS: f64 = 5.0;
pub const MAX_COOLDOWN_SECONDS: f64 = 30.0 * 86_400.0;

#[derive(Debug, Clone, Copy)]
pub struct QuotaHostSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub window_seconds: u64,
    pub soft_limit_bytes: u64,
    pub scope: &'static str, // "ip" | "global"
    pub note: &'static str,
}

const GIB: u64 = 1024 * 1024 * 1024;

/// All 17 first-class quota-tracked hosts matching v1.8.14 `QUOTA_HOSTS`.
pub const QUOTA_HOSTS: &[QuotaHostSpec] = &[
    QuotaHostSpec {
        key: "mega",
        label: "MEGA",
        window_seconds: 6 * 3600,
        soft_limit_bytes: 5 * GIB,
        scope: "ip",
        note: "IP-scoped 6-hour rolling transfer quota (~5 GB free tier). Automatically rotates through proxy pool or dual-stack IPv6/IPv4.",
    },
    QuotaHostSpec {
        key: "pixeldrain",
        label: "Pixeldrain",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 6 * GIB,
        scope: "ip",
        note: "IP-scoped rolling 24-hour free bandwidth allowance (~6 GB before throttling).",
    },
    QuotaHostSpec {
        key: "1fichier",
        label: "1Fichier",
        window_seconds: 3600,
        soft_limit_bytes: 0,
        scope: "ip",
        note: "Free-tier per-IP slot cooldown between downloads. Proxy rotation bypasses wait timers.",
    },
    QuotaHostSpec {
        key: "gdrive",
        label: "Google Drive",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 0,
        scope: "global",
        note: "Per-file global Google quota — IP rotation cannot bypass global file caps.",
    },
    QuotaHostSpec {
        key: "gofile",
        label: "GoFile",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 0,
        scope: "ip",
        note: "High-speed guest downloads with isolated per-proxy session tokens.",
    },
    QuotaHostSpec {
        key: "krakenfiles",
        label: "Krakenfiles",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 0,
        scope: "ip",
        note: "IP-scoped free host with session-token download links.",
    },
    QuotaHostSpec {
        key: "buzzheavier",
        label: "Buzzheavier",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 0,
        scope: "ip",
        note: "Fast free filehoster with per-IP concurrency limits.",
    },
    QuotaHostSpec {
        key: "mediafire",
        label: "MediaFire",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 0,
        scope: "ip",
        note: "Free direct downloads with per-IP rate limiting.",
    },
    QuotaHostSpec {
        key: "yandex",
        label: "Yandex Disk",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 0,
        scope: "global",
        note: "Public share global download cap — IP rotation cannot bypass share limits.",
    },
    QuotaHostSpec {
        key: "pcloud",
        label: "pCloud",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 0,
        scope: "global",
        note: "Public link global traffic cap.",
    },
    QuotaHostSpec {
        key: "workupload",
        label: "Workupload",
        window_seconds: 3600,
        soft_limit_bytes: 0,
        scope: "ip",
        note: "IP-scoped free session cooldowns.",
    },
    QuotaHostSpec {
        key: "rapidgator",
        label: "Rapidgator",
        window_seconds: 2 * 3600,
        soft_limit_bytes: 0,
        scope: "ip",
        note: "Strict free-tier IP cooldown (~2h between transfers). Use Debrid or Proxy Pool.",
    },
    QuotaHostSpec {
        key: "sendcm",
        label: "Send.cm / Send.now",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 0,
        scope: "ip",
        note: "IP-scoped XFileSharing host with periodic free slot cooldowns.",
    },
    QuotaHostSpec {
        key: "datanodes",
        label: "DataNodes",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 0,
        scope: "ip",
        note: "IP-scoped XFileSharing host.",
    },
    QuotaHostSpec {
        key: "swisstransfer",
        label: "SwissTransfer",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 0,
        scope: "global",
        note: "Transfer-wide global download count/traffic cap.",
    },
    QuotaHostSpec {
        key: "dropbox",
        label: "Dropbox",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 20 * GIB,
        scope: "global",
        note: "Account-wide Dropbox bandwidth limit — IP rotation cannot bypass global caps.",
    },
    QuotaHostSpec {
        key: "box",
        label: "Box",
        window_seconds: 24 * 3600,
        soft_limit_bytes: 10 * GIB,
        scope: "global",
        note: "Account-wide Box shared-link bandwidth cap.",
    },
];

pub const GLOBAL_CAP_HOSTS: &[&str] = &[
    "gdrive",
    "yandex",
    "pcloud",
    "swisstransfer",
    "dropbox",
    "box",
];

const HOST_DOMAIN_MAP: &[(&str, &str)] = &[
    ("mega.nz", "mega"),
    ("mega.co.nz", "mega"),
    ("pixeldrain.com", "pixeldrain"),
    ("1fichier.com", "1fichier"),
    ("drive.google.com", "gdrive"),
    ("docs.google.com", "gdrive"),
    ("drive.usercontent.google.com", "gdrive"),
    ("gofile.io", "gofile"),
    ("krakenfiles.com", "krakenfiles"),
    ("buzzheavier.com", "buzzheavier"),
    ("bzzhr.co", "buzzheavier"),
    ("mediafire.com", "mediafire"),
    ("disk.yandex.com", "yandex"),
    ("disk.yandex.ru", "yandex"),
    ("yadi.sk", "yandex"),
    ("pcloud.link", "pcloud"),
    ("my.pcloud.com", "pcloud"),
    ("pcloud.com", "pcloud"),
    ("workupload.com", "workupload"),
    ("rapidgator.net", "rapidgator"),
    ("rg.to", "rapidgator"),
    ("send.cm", "sendcm"),
    ("send.now", "sendcm"),
    ("datanodes.to", "datanodes"),
    ("swisstransfer.com", "swisstransfer"),
    ("dropbox.com", "dropbox"),
    ("dropboxusercontent.com", "dropbox"),
    ("box.com", "box"),
    ("boxcloud.com", "box"),
    // 22 extra IP-scoped hosters
    ("fileq.net", "fileq"),
    ("katfile.com", "katfile"),
    ("katfile.cloud", "katfile"),
    ("katfile.biz", "katfile"),
    ("katfile.cc", "katfile"),
    ("katfile.online", "katfile"),
    ("ddownload.com", "ddownload"),
    ("ddl.to", "ddownload"),
    ("nitroflare.com", "nitroflare"),
    ("turbobit.net", "turbobit"),
    ("hitfile.net", "hitfile"),
    ("k2s.cc", "keep2share"),
    ("keep2share.cc", "keep2share"),
    ("fikper.com", "fikper"),
    ("uploady.io", "uploady"),
    ("clicknupload.click", "clicknupload"),
    ("clicknupload.space", "clicknupload"),
    ("clicknupload.vip", "clicknupload"),
    ("dailyuploads.net", "dailyuploads"),
    ("usersdrive.com", "usersdrive"),
    ("drop.download", "dropdownload"),
    ("filedot.to", "filedot"),
    ("hexupload.net", "hexupload"),
    ("megaup.net", "megaup"),
    ("uploadgig.com", "uploadgig"),
    ("filefactory.com", "filefactory"),
    ("mexashare.com", "mexashare"),
    ("rapidrar.com", "rapidrar"),
    ("alfafile.net", "alfafile"),
    ("douploads.net", "douploads"),
];

/// Map any URL to its canonical quota `host_key` (or empty string if unmapped).
pub fn host_key_from_url(raw_url: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url) else {
        return String::new();
    };
    let Some(host) = parsed.host_str() else {
        return String::new();
    };
    host_key_from_hostname(host)
}

pub fn host_key_from_hostname(raw_host: &str) -> String {
    let host = normalize_host_dots(raw_host);
    if host.is_empty() {
        return String::new();
    }
    for (domain, key) in HOST_DOMAIN_MAP {
        if host == *domain || host.ends_with(&format!(".{domain}")) {
            return (*key).to_string();
        }
    }
    String::new()
}

/// Return true if `host_key` has IP-scoped quotas (False only for the 6 global-cap hosts).
pub fn is_ip_scoped_quota_host(host_key: &str) -> bool {
    let k = host_key.trim().to_ascii_lowercase();
    !GLOBAL_CAP_HOSTS.contains(&k.as_str())
}

pub fn lookup_quota_spec(host_key: &str) -> Option<&'static QuotaHostSpec> {
    QUOTA_HOSTS.iter().find(|s| s.key == host_key)
}

/// Parse `X-MEGA-Time-Left` or `Retry-After` (numeric seconds or RFC 9110 HTTP-date).
/// Returns `(wait_seconds, is_exact)`.
pub fn parse_retry_after_header(
    mega_time_left: Option<&str>,
    retry_after: Option<&str>,
) -> (f64, bool) {
    for raw in [mega_time_left, retry_after].into_iter().flatten() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(secs) = trimmed.parse::<f64>()
            && secs.is_finite()
            && secs >= 0.0
        {
            return (secs.clamp(MIN_COOLDOWN_SECONDS, MAX_COOLDOWN_SECONDS), true);
        }
        if let Ok(dt) = httpdate::parse_http_date(trimmed) {
            let now = std::time::SystemTime::now();
            match dt.duration_since(now) {
                Ok(dur) => {
                    let secs = dur.as_secs_f64();
                    return (secs.clamp(MIN_COOLDOWN_SECONDS, MAX_COOLDOWN_SECONDS), true);
                }
                Err(_) => {
                    // RFC 9110 §10.2.3: any HTTP-date in the past means the retry window has
                    // already elapsed; clamp to MIN_COOLDOWN_SECONDS rather than falling through
                    // to the 1-hour unknown-cooldown default.
                    return (MIN_COOLDOWN_SECONDS, true);
                }
            }
        }
    }
    (3600.0, false)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteCooldownEntry {
    pub route_id: String,
    pub reset_at: f64,
    pub remaining_seconds: u64,
    pub reason: String,
    pub exact: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostQuotaCard {
    pub host: String,
    pub label: String,
    pub used_bytes: u64,
    pub window_seconds: u64,
    pub soft_limit_bytes: u64,
    pub percent_used: f32,
    pub reset_at: f64,
    pub remaining_seconds: u64,
    pub exact_reset: bool,
    pub reason: String,
    pub note: String,
    pub quota_scope: String, // "ip" | "global"
    pub route_cooldowns: Vec<RouteCooldownEntry>,
    pub direct_remaining_seconds: u64,
    pub direct_reset_at: f64,
    pub proxy_cooling_count: usize,
    pub route_cooling_count: usize,
    pub earliest_reset_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct QuotaSnapshot {
    pub hosts: Vec<HostQuotaCard>,
    pub active_cooldowns: usize,
    pub active_route_cooldowns: usize,
    pub next_reset_seconds: u64,
}

type CooldownKey = (String, String);
type CooldownEntry = (f64, String, bool);

/// TTL for cached per-host rolling byte-usage totals so 500ms telemetry ticks do not
/// hammer SQLite with 17+ `SUM(bytes)` queries per tick.
const USAGE_CACHE_TTL: Duration = Duration::from_secs(30);

pub struct QuotaTracker {
    db: Arc<Database>,
    cooldown_cache: RwLock<HashMap<CooldownKey, CooldownEntry>>,
    /// Per-host `(used_bytes, fetched_at, entry_gen)` rolling-window cache tracked on a monotonic clock.
    usage_cache: RwLock<HashMap<String, (u64, Instant, u64)>>,
    /// Monotonic generation bumped on every usage mutation so concurrent SQLite reads never
    /// overwrite fresher `record_bytes` / `reset_usage` / `reload_from_db` state.
    usage_gen: AtomicU64,
}

impl QuotaTracker {
    pub fn new(db: Arc<Database>) -> Self {
        let tracker = Self {
            db,
            cooldown_cache: RwLock::new(HashMap::new()),
            usage_cache: RwLock::new(HashMap::new()),
            usage_gen: AtomicU64::new(0),
        };
        tracker.reload_from_db();
        tracker
    }

    pub fn reload_from_db(&self) {
        let now = unix_now_f64();
        if let Ok(rows) = self.db.load_active_cooldowns(now) {
            let mut map = self.cooldown_cache.write();
            map.clear();
            for (hk, rid, reset_at, reason, exact) in rows {
                if reset_at.is_finite() && reset_at > now {
                    map.insert((hk, rid), (reset_at, reason, exact));
                }
            }
        }
        let mut cache = self.usage_cache.write();
        self.usage_gen.fetch_add(1, Ordering::AcqRel);
        cache.clear();
    }

    pub fn record_bytes(&self, host_key: &str, bytes: u64) {
        if host_key.is_empty() || bytes == 0 {
            return;
        }
        let pre_gen = self
            .usage_gen
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let _ = self.db.record_quota_bytes(host_key, bytes);
        let mut cache = self.usage_cache.write();
        self.usage_gen.fetch_add(1, Ordering::AcqRel);
        if let Some((used, _, entry_gen)) = cache.get_mut(host_key) {
            if *entry_gen < pre_gen {
                *used = used.saturating_add(bytes);
            } else {
                // Entry was populated concurrently with our SQLite write; drop so next read
                // fetches exact ground truth without risking double-counting.
                cache.remove(host_key);
            }
        }
    }

    /// Cheap lock-only check for whether any host/route currently has an unexpired cooldown.
    /// Executes ZERO SQLite queries.
    pub fn has_active_cooldowns(&self) -> bool {
        let now = unix_now_f64();
        self.cooldown_cache
            .read()
            .values()
            .any(|(reset_at, _, _)| *reset_at > now)
    }

    /// Cheap lock-only count of currently active (unexpired) route cooldown entries.
    /// Executes ZERO SQLite queries.
    pub fn active_cooldown_count(&self) -> usize {
        let now = unix_now_f64();
        self.cooldown_cache
            .read()
            .values()
            .filter(|(reset_at, _, _)| *reset_at > now)
            .count()
    }

    /// Evict expired cooldown entries from the in-memory cache (and SQLite only when any expired).
    /// Returns `true` if at least one expired cooldown was popped.
    pub fn pop_expired_cooldowns_if_any(&self) -> bool {
        let now = unix_now_f64();
        {
            let map = self.cooldown_cache.read();
            if !map.values().any(|(reset_at, _, _)| *reset_at <= now) {
                return false;
            }
        }
        let removed = {
            let mut map = self.cooldown_cache.write();
            let before = map.len();
            map.retain(|_, (reset_at, _, _)| *reset_at > now);
            map.len() < before
        };
        if removed {
            let _ = self.db.prune_expired_cooldowns(now);
        }
        removed
    }

    pub fn set_cooldown(
        &self,
        host_key: &str,
        wait_seconds: f64,
        reason: &str,
        exact: bool,
        route_id: &str,
    ) -> f64 {
        if host_key.is_empty() {
            return 0.0;
        }
        let clamped = if wait_seconds.is_finite() {
            wait_seconds.clamp(MIN_COOLDOWN_SECONDS, MAX_COOLDOWN_SECONDS)
        } else {
            MIN_COOLDOWN_SECONDS
        };
        let reset_at = unix_now_f64() + clamped;
        let eff_route = if route_id.trim().is_empty() {
            "direct"
        } else {
            route_id.trim()
        };
        let clean_reason = redact_proxy_secrets(reason, &[]);
        {
            let mut map = self.cooldown_cache.write();
            map.insert(
                (host_key.to_string(), eff_route.to_string()),
                (reset_at, clean_reason.clone(), exact),
            );
        }
        let _ = self
            .db
            .set_host_cooldown(host_key, eff_route, reset_at, &clean_reason, exact);
        reset_at
    }

    pub fn is_route_cooling(&self, host_key: &str, route_id: &str) -> Option<f64> {
        let now = unix_now_f64();
        let eff = if route_id.is_empty() {
            "direct"
        } else {
            route_id
        };
        let map = self.cooldown_cache.read();
        if let Some((reset_at, _, _)) = map.get(&(host_key.to_string(), eff.to_string()))
            && *reset_at > now
        {
            return Some(*reset_at);
        }
        None
    }

    /// Return `0.0` if ANY candidate route is currently free, else the earliest `reset_at`.
    pub fn get_earliest_cooldown(&self, host_key: &str, candidate_routes: &[String]) -> f64 {
        if host_key.is_empty() || candidate_routes.is_empty() {
            return 0.0;
        }
        let now = unix_now_f64();
        let map = self.cooldown_cache.read();
        let mut earliest = f64::INFINITY;
        for rid in candidate_routes {
            match map.get(&(host_key.to_string(), rid.clone())) {
                Some((reset_at, _, _)) if *reset_at > now => {
                    if *reset_at < earliest {
                        earliest = *reset_at;
                    }
                }
                _ => return 0.0, // At least one route is free!
            }
        }
        if earliest.is_finite() { earliest } else { 0.0 }
    }

    pub fn clear_cooldown(&self, host_key: &str, route_id: Option<&str>) {
        {
            let mut map = self.cooldown_cache.write();
            map.retain(|(hk, rid), _| {
                if hk != host_key {
                    return true;
                }
                if let Some(target) = route_id {
                    rid != target && !rid.starts_with(&format!("{target}#"))
                } else {
                    false
                }
            });
        }
        let _ = self.db.clear_host_cooldown(host_key, route_id);
    }

    pub fn clear_route_cooldowns(&self, route_id: &str) {
        {
            let mut map = self.cooldown_cache.write();
            map.retain(|(_, rid), _| rid != route_id && !rid.starts_with(&format!("{route_id}#")));
        }
        let _ = self.db.clear_route_cooldowns(route_id);
    }

    pub fn clear_direct_ip_scoped_cooldowns(&self) {
        {
            let mut map = self.cooldown_cache.write();
            map.retain(|(hk, rid), _| {
                if !is_ip_scoped_quota_host(hk) {
                    return true;
                }
                !matches!(rid.as_str(), "direct" | "direct_ipv4" | "direct_ipv6")
            });
        }
        // Atomically clear all direct cooldowns for every IP-scoped hoster in SQLite
        // (covers all 17 primary + 22 extra hosters while preserving the 6 GLOBAL_CAP_HOSTS).
        let _ = self.db.clear_direct_cooldowns_except(GLOBAL_CAP_HOSTS);
    }

    pub fn reset_usage(&self, host_key: &str) {
        self.usage_gen.fetch_add(1, Ordering::AcqRel);
        let ok = self.db.clear_quota_events(host_key).is_ok();
        let mut cache = self.usage_cache.write();
        let post_gen = self
            .usage_gen
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if ok {
            cache.insert(host_key.to_string(), (0, Instant::now(), post_gen));
        } else {
            cache.remove(host_key);
        }
    }

    fn resolve_used_bytes_map(&self, keys: &[(String, u64)], now: f64) -> HashMap<String, u64> {
        let mut out = HashMap::with_capacity(keys.len());
        let mut stale: Vec<(&str, f64)> = Vec::new();
        let mono_now = Instant::now();
        let gen_before = {
            let cache = self.usage_cache.read();
            let current_gen = self.usage_gen.load(Ordering::Acquire);
            for (hk, window_secs) in keys {
                match cache.get(hk) {
                    Some(&(used, fetched_at, _))
                        if mono_now.saturating_duration_since(fetched_at) < USAGE_CACHE_TTL =>
                    {
                        out.insert(hk.clone(), used);
                    }
                    _ => stale.push((hk.as_str(), now - *window_secs as f64)),
                }
            }
            current_gen
        };
        if !stale.is_empty()
            && let Ok(fresh) = self.db.sum_quota_bytes_batch(&stale)
        {
            let fetched_at = Instant::now();
            let mut cache = self.usage_cache.write();
            let can_cache = self.usage_gen.load(Ordering::Acquire) == gen_before;
            for (hk, _) in &stale {
                let used = fresh.get(*hk).copied().unwrap_or(0);
                if can_cache {
                    cache.insert((*hk).to_string(), (used, fetched_at, gen_before));
                }
                out.insert((*hk).to_string(), used);
            }
        }
        out
    }

    pub fn get_snapshot(&self) -> QuotaSnapshot {
        let now = unix_now_f64();

        // Snapshot only active (unexpired) cooldowns under the read guard, then drop the lock
        // before running SQLite I/O in `resolve_used_bytes_map`.
        let mut active_by_host: HashMap<String, Vec<(String, f64, String, bool)>> = HashMap::new();
        {
            let map = self.cooldown_cache.read();
            for ((hk, rid), (reset_at, reason, exact)) in map.iter() {
                if *reset_at > now {
                    active_by_host.entry(hk.clone()).or_default().push((
                        rid.clone(),
                        *reset_at,
                        reason.clone(),
                        *exact,
                    ));
                }
            }
        }

        // Deterministic sort of route cooldowns per host by route key
        for routes in active_by_host.values_mut() {
            routes.sort_by(|a, b| a.0.cmp(&b.0));
        }

        // Collect all 17 primary hosts + any extra hosters with an ACTIVE cooldown (sorted by host key)
        let mut seen_keys: Vec<String> = QUOTA_HOSTS.iter().map(|s| s.key.to_string()).collect();
        let mut extra_keys: Vec<String> = active_by_host
            .keys()
            .filter(|hk| !seen_keys.contains(*hk))
            .cloned()
            .collect();
        extra_keys.sort();
        seen_keys.extend(extra_keys);

        let key_windows: Vec<(String, u64)> = seen_keys
            .iter()
            .map(|hk| {
                let w = lookup_quota_spec(hk)
                    .map(|s| s.window_seconds)
                    .unwrap_or(86_400);
                (hk.clone(), w)
            })
            .collect();
        let used_map = self.resolve_used_bytes_map(&key_windows, now);

        let mut hosts = Vec::with_capacity(seen_keys.len());
        let mut active_hosts = 0usize;
        let mut active_routes = 0usize;
        let mut next_reset = u64::MAX;

        for hk in seen_keys {
            let spec = lookup_quota_spec(&hk);
            let window_secs = spec.map(|s| s.window_seconds).unwrap_or(86_400);
            let soft_limit = spec.map(|s| s.soft_limit_bytes).unwrap_or(0);
            let label = spec
                .map(|s| s.label.to_string())
                .unwrap_or_else(|| hk.clone());
            let scope = spec.map(|s| s.scope.to_string()).unwrap_or_else(|| {
                if is_ip_scoped_quota_host(&hk) {
                    "ip".into()
                } else {
                    "global".into()
                }
            });
            let note = spec.map(|s| s.note.to_string()).unwrap_or_default();

            let used = used_map.get(&hk).copied().unwrap_or(0);
            let pct = if soft_limit > 0 {
                ((used as f64 / soft_limit as f64) * 100.0).clamp(0.0, 100.0) as f32
            } else {
                0.0
            };

            let mut route_cds = Vec::new();
            let mut direct_reset = 0.0f64;
            let mut proxy_cool_cnt = 0usize;
            let mut earliest_reset = 0.0f64;
            let mut primary_reason = String::new();
            let mut primary_exact = false;

            if let Some(routes) = active_by_host.get(&hk) {
                for (rid, reset_at, reason, exact) in routes {
                    let rem = (*reset_at - now).ceil().max(0.0) as u64;
                    if matches!(rid.as_str(), "direct" | "direct_ipv4" | "direct_ipv6") {
                        if *reset_at > direct_reset {
                            direct_reset = *reset_at;
                        }
                    } else {
                        proxy_cool_cnt += 1;
                    }
                    if earliest_reset == 0.0 || *reset_at < earliest_reset {
                        earliest_reset = *reset_at;
                        primary_reason = reason.clone();
                        primary_exact = *exact;
                    }
                    route_cds.push(RouteCooldownEntry {
                        route_id: rid.clone(),
                        reset_at: *reset_at,
                        remaining_seconds: rem,
                        reason: reason.clone(),
                        exact: *exact,
                    });
                }
            }

            if !route_cds.is_empty() {
                active_hosts += 1;
                active_routes += route_cds.len();
                let rem = (earliest_reset - now).ceil().max(0.0) as u64;
                if rem > 0 && rem < next_reset {
                    next_reset = rem;
                }
            }

            let direct_rem = if direct_reset > now {
                (direct_reset - now).ceil() as u64
            } else {
                0
            };
            let rem_overall = if earliest_reset > now {
                (earliest_reset - now).ceil() as u64
            } else {
                0
            };

            hosts.push(HostQuotaCard {
                host: hk,
                label,
                used_bytes: used,
                window_seconds: window_secs,
                soft_limit_bytes: soft_limit,
                percent_used: pct,
                reset_at: earliest_reset,
                remaining_seconds: rem_overall,
                exact_reset: primary_exact,
                reason: primary_reason,
                note,
                quota_scope: scope,
                route_cooling_count: route_cds.len(),
                route_cooldowns: route_cds,
                direct_remaining_seconds: direct_rem,
                direct_reset_at: direct_reset,
                proxy_cooling_count: proxy_cool_cnt,
                earliest_reset_at: earliest_reset,
            });
        }

        QuotaSnapshot {
            hosts,
            active_cooldowns: active_hosts,
            active_route_cooldowns: active_routes,
            next_reset_seconds: if next_reset == u64::MAX {
                0
            } else {
                next_reset
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn host_mapping_and_global_vs_ip_scope() {
        assert_eq!(host_key_from_url("https://mega.nz/file/abc#def"), "mega");
        assert_eq!(
            host_key_from_url("https://s2.fileq.net/d/xyz/test.rar"),
            "fileq"
        );
        assert_eq!(
            host_key_from_url("https://drive.usercontent.google.com/download?id=1"),
            "gdrive"
        );
        assert!(is_ip_scoped_quota_host("mega"));
        assert!(is_ip_scoped_quota_host("fileq"));
        assert!(!is_ip_scoped_quota_host("gdrive"));
        assert!(!is_ip_scoped_quota_host("dropbox"));
    }

    #[test]
    fn per_route_cooldown_and_retry_after() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("q.db")).unwrap());
        let qt = QuotaTracker::new(db);
        let (secs, exact) = parse_retry_after_header(Some("120"), None);
        assert_eq!(secs, 120.0);
        assert!(exact);

        qt.set_cooldown("mega", 60.0, "HTTP 509", true, "direct");
        assert!(qt.is_route_cooling("mega", "direct").is_some());
        assert_eq!(
            qt.get_earliest_cooldown("mega", &["direct".into(), "proxy1".into()]),
            0.0
        );
        assert!(qt.get_earliest_cooldown("mega", &["direct".into()]) > 0.0);
    }

    #[test]
    fn clear_direct_ip_scoped_cooldowns_clears_extra_22_hosters_in_sqlite_and_keeps_globals() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("q39.db")).unwrap());
        let qt = QuotaTracker::new(db.clone());

        qt.set_cooldown("mega", 1200.0, "509", true, "direct");
        qt.set_cooldown("fileq", 1200.0, "slot", true, "direct");
        qt.set_cooldown("katfile", 1200.0, "slot", true, "direct_ipv6");
        qt.set_cooldown("fileq", 1200.0, "slot", true, "proxy_abc");
        qt.set_cooldown("gdrive", 1200.0, "global", true, "direct");

        qt.clear_direct_ip_scoped_cooldowns();

        // Reload fresh QuotaTracker from SQLite to verify persistence was cleared too!
        let qt_reloaded = QuotaTracker::new(db);
        assert!(qt_reloaded.is_route_cooling("mega", "direct").is_none());
        assert!(qt_reloaded.is_route_cooling("fileq", "direct").is_none());
        assert!(
            qt_reloaded
                .is_route_cooling("katfile", "direct_ipv6")
                .is_none()
        );
        // Proxy route cooldown and global-cap host cooldown MUST survive
        assert!(qt_reloaded.is_route_cooling("fileq", "proxy_abc").is_some());
        assert!(qt_reloaded.is_route_cooling("gdrive", "direct").is_some());
    }

    #[test]
    fn usage_cache_tracks_record_and_reset_and_lock_only_cooldown_helpers_work() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("q_cache.db")).unwrap());
        let qt = QuotaTracker::new(db);

        assert!(!qt.has_active_cooldowns());
        assert_eq!(qt.active_cooldown_count(), 0);
        assert!(!qt.pop_expired_cooldowns_if_any());

        // Populate cache via snapshot, then record_bytes and reset_usage
        let snap0 = qt.get_snapshot();
        let mega0 = snap0.hosts.iter().find(|h| h.host == "mega").unwrap();
        assert_eq!(mega0.used_bytes, 0);

        qt.record_bytes("mega", 4096);
        qt.record_bytes("mega", 1024);
        let snap1 = qt.get_snapshot();
        let mega1 = snap1.hosts.iter().find(|h| h.host == "mega").unwrap();
        assert_eq!(mega1.used_bytes, 5120);

        qt.reset_usage("mega");
        let snap2 = qt.get_snapshot();
        let mega2 = snap2.hosts.iter().find(|h| h.host == "mega").unwrap();
        assert_eq!(mega2.used_bytes, 0);

        // Lock-only cooldown helpers + expired pruning
        qt.set_cooldown("mega", 60.0, "509", true, "direct");
        assert!(qt.has_active_cooldowns());
        assert_eq!(qt.active_cooldown_count(), 1);
        assert!(!qt.pop_expired_cooldowns_if_any());

        // Inject an already-expired cooldown directly into cache and verify pop_expired_cooldowns_if_any()
        qt.cooldown_cache.write().insert(
            ("pixeldrain".into(), "direct".into()),
            (1.0, "expired".into(), true),
        );
        assert!(qt.pop_expired_cooldowns_if_any());
        assert!(!qt.pop_expired_cooldowns_if_any());
        assert_eq!(qt.active_cooldown_count(), 1);
    }

    #[test]
    fn non_finite_cooldown_defaults_to_min_and_never_immortalizes() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("q_nan.db")).unwrap());
        let qt = QuotaTracker::new(db);

        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let before = unix_now_f64();
            let reset_at = qt.set_cooldown("mega", bad, "bad-header", false, "direct");
            assert!(reset_at.is_finite(), "reset_at must be finite for {bad}");
            let delta = reset_at - before;
            assert!(
                (MIN_COOLDOWN_SECONDS - 0.5..=MIN_COOLDOWN_SECONDS + 2.0).contains(&delta),
                "expected ~{MIN_COOLDOWN_SECONDS}s cooldown for {bad}, got {delta}s"
            );
        }
    }

    #[test]
    fn snapshot_hides_expired_extra_hosters_and_sorts_deterministically() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("q_sort.db")).unwrap());
        let qt = QuotaTracker::new(db);

        // Add active extra hosters out of alphabetical order and multiple routes out of order
        qt.set_cooldown("turbobit", 120.0, "wait", true, "proxy_z");
        qt.set_cooldown("turbobit", 90.0, "wait", true, "direct");
        qt.set_cooldown("turbobit", 150.0, "wait", true, "proxy_a");
        qt.set_cooldown("alfafile", 120.0, "wait", true, "direct");

        // Inject an expired extra hoster directly into cache (ghost card regression check)
        qt.cooldown_cache.write().insert(
            ("katfile".into(), "direct".into()),
            (1.0, "expired".into(), true),
        );

        let snap = qt.get_snapshot();
        // Expired extra hoster `katfile` MUST NOT appear as a ghost card
        assert!(
            snap.hosts.iter().all(|h| h.host != "katfile"),
            "expired extra hoster must not appear in snapshot"
        );
        // Active extra hosters appear after the 17 primary hosts in sorted order
        let extra_hosts: Vec<&str> = snap.hosts[QUOTA_HOSTS.len()..]
            .iter()
            .map(|h| h.host.as_str())
            .collect();
        assert_eq!(extra_hosts, vec!["alfafile", "turbobit"]);

        // Route cooldowns for `turbobit` are deterministically sorted by route_id
        let tb = snap.hosts.iter().find(|h| h.host == "turbobit").unwrap();
        let routes: Vec<&str> = tb
            .route_cooldowns
            .iter()
            .map(|r| r.route_id.as_str())
            .collect();
        assert_eq!(routes, vec!["direct", "proxy_a", "proxy_z"]);
    }

    #[test]
    fn usage_cache_never_caches_zero_on_sqlite_error_and_bumps_generation() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("q_err.db");
        let db = Arc::new(Database::open(&db_path).unwrap());
        let qt = QuotaTracker::new(db.clone());

        let g0 = qt.usage_gen.load(Ordering::Acquire);
        qt.record_bytes("mega", 2048);
        let g1 = qt.usage_gen.load(Ordering::Acquire);
        assert!(g1 > g0);

        qt.reset_usage("mega");
        let g2 = qt.usage_gen.load(Ordering::Acquire);
        assert!(g2 > g1);

        qt.reload_from_db();
        let g3 = qt.usage_gen.load(Ordering::Acquire);
        assert!(g3 > g2);

        // Simulate a SQLite query error by temporarily dropping `quota_events` via a second handle
        {
            let raw = rusqlite::Connection::open(&db_path).unwrap();
            raw.execute("DROP TABLE quota_events", []).unwrap();
        }
        let keys = vec![("mega".to_string(), 6 * 3600)];
        let failed = qt.resolve_used_bytes_map(&keys, unix_now_f64());
        assert!(failed.is_empty());
        assert!(
            !qt.usage_cache.read().contains_key("mega"),
            "SQLite error MUST NOT poison usage_cache with 0"
        );

        // Recreate table and insert real usage; next lookup must hit SQLite and see the real total
        {
            let raw = rusqlite::Connection::open(&db_path).unwrap();
            raw.execute(
                "CREATE TABLE quota_events (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, bytes INTEGER NOT NULL, ts REAL NOT NULL)",
                [],
            )
            .unwrap();
        }
        qt.record_bytes("mega", 8192);
        let recovered = qt.resolve_used_bytes_map(&keys, unix_now_f64());
        assert_eq!(recovered.get("mega").copied(), Some(8192));
    }

    #[test]
    fn parse_retry_after_handles_zero_subsecond_and_recent_http_dates() {
        // Numeric 0 and sub-second values clamp to MIN_COOLDOWN_SECONDS with exact=true
        assert_eq!(
            parse_retry_after_header(None, Some("0")),
            (MIN_COOLDOWN_SECONDS, true)
        );
        assert_eq!(
            parse_retry_after_header(Some("0.5"), None),
            (MIN_COOLDOWN_SECONDS, true)
        );
        // Negative values still fall back to default
        assert_eq!(parse_retry_after_header(None, Some("-10")), (3600.0, false));

        // HTTP-date right at `now` and slightly behind `now` (clock skew) return (MIN, true)
        let now_str = httpdate::fmt_http_date(std::time::SystemTime::now());
        assert_eq!(
            parse_retry_after_header(None, Some(&now_str)),
            (MIN_COOLDOWN_SECONDS, true)
        );
        let behind_str =
            httpdate::fmt_http_date(std::time::SystemTime::now() - Duration::from_secs(10));
        assert_eq!(
            parse_retry_after_header(None, Some(&behind_str)),
            (MIN_COOLDOWN_SECONDS, true)
        );
        // Any past HTTP-date (even >300s ago) also clamps to MIN_COOLDOWN_SECONDS per RFC 9110
        let stale_past_str =
            httpdate::fmt_http_date(std::time::SystemTime::now() - Duration::from_secs(600));
        assert_eq!(
            parse_retry_after_header(None, Some(&stale_past_str)),
            (MIN_COOLDOWN_SECONDS, true)
        );

        // Future HTTP-date returns exact clamped duration
        let future_str =
            httpdate::fmt_http_date(std::time::SystemTime::now() + Duration::from_secs(90));
        let (secs, exact) = parse_retry_after_header(None, Some(&future_str));
        assert!(exact);
        assert!((80.0..=95.0).contains(&secs), "unexpected secs: {secs}");
    }

    #[test]
    fn set_cooldown_redacts_secrets_in_memory_and_sqlite() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("q_redact.db")).unwrap());
        let qt = QuotaTracker::new(db.clone());

        qt.set_cooldown(
            "mega",
            120.0,
            "HTTP 509 via socks5h://alice:superSecretPass@10.0.0.1:1080?apikey=KEY999",
            true,
            "direct",
        );

        let snap = qt.get_snapshot();
        let mega = snap.hosts.iter().find(|h| h.host == "mega").unwrap();
        assert!(!mega.reason.contains("superSecretPass"));
        assert!(!mega.reason.contains("KEY999"));
        assert!(mega.reason.contains("socks5h://***@10.0.0.1:1080"));

        let reloaded = QuotaTracker::new(db);
        let snap2 = reloaded.get_snapshot();
        let mega2 = snap2.hosts.iter().find(|h| h.host == "mega").unwrap();
        assert!(!mega2.reason.contains("superSecretPass"));
        assert!(!mega2.reason.contains("KEY999"));
    }
}
