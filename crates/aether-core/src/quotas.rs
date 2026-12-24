// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Host quota tracking, rolling byte windows, per-route cooldown management,
//! and RFC 9110 / MEGA header retry parsing across 39 mapped filehosters.

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::database::Database;
use crate::models::unix_now_f64;
use crate::security::normalize_host_dots;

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

/// Parse `X-MEGA-Time-Left` or `Retry-After` (integer seconds or RFC 9110 HTTP-date).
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
            && secs.is_finite() && secs >= 1.0 {
                return (secs.clamp(MIN_COOLDOWN_SECONDS, MAX_COOLDOWN_SECONDS), true);
            }
        if let Ok(dt) = httpdate::parse_http_date(trimmed)
            && let Ok(dur) = dt.duration_since(std::time::SystemTime::now()) {
                let secs = dur.as_secs_f64();
                if secs >= 1.0 {
                    return (secs.clamp(MIN_COOLDOWN_SECONDS, MAX_COOLDOWN_SECONDS), true);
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

pub struct QuotaTracker {
    db: Arc<Database>,
    cooldown_cache: RwLock<HashMap<CooldownKey, CooldownEntry>>,
}

impl QuotaTracker {
    pub fn new(db: Arc<Database>) -> Self {
        let tracker = Self {
            db,
            cooldown_cache: RwLock::new(HashMap::new()),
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
                if reset_at > now {
                    map.insert((hk, rid), (reset_at, reason, exact));
                }
            }
        }
    }

    pub fn record_bytes(&self, host_key: &str, bytes: u64) {
        if host_key.is_empty() || bytes == 0 {
            return;
        }
        let _ = self.db.record_quota_bytes(host_key, bytes);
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
        let clamped = wait_seconds.clamp(MIN_COOLDOWN_SECONDS, MAX_COOLDOWN_SECONDS);
        let reset_at = unix_now_f64() + clamped;
        let eff_route = if route_id.trim().is_empty() {
            "direct"
        } else {
            route_id.trim()
        };
        {
            let mut map = self.cooldown_cache.write();
            map.insert(
                (host_key.to_string(), eff_route.to_string()),
                (reset_at, reason.to_string(), exact),
            );
        }
        let _ = self
            .db
            .set_host_cooldown(host_key, eff_route, reset_at, reason, exact);
        reset_at
    }

    pub fn is_route_cooling(&self, host_key: &str, route_id: &str) -> Option<f64> {
        let now = unix_now_f64();
        let eff = if route_id.is_empty() { "direct" } else { route_id };
        let map = self.cooldown_cache.read();
        if let Some((reset_at, _, _)) = map.get(&(host_key.to_string(), eff.to_string()))
            && *reset_at > now {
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
        if earliest.is_finite() {
            earliest
        } else {
            0.0
        }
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
        let _ = self.db.clear_quota_events(host_key);
    }

    pub fn get_snapshot(&self) -> QuotaSnapshot {
        let now = unix_now_f64();
        let map = self.cooldown_cache.read();

        let mut hosts = Vec::with_capacity(QUOTA_HOSTS.len());
        let mut active_hosts = 0usize;
        let mut active_routes = 0usize;
        let mut next_reset = u64::MAX;

        // Collect all 17 primary hosts + any dynamically cooled extra hosters
        let mut seen_keys: Vec<String> = QUOTA_HOSTS.iter().map(|s| s.key.to_string()).collect();
        for (hk, _) in map.keys() {
            if !seen_keys.contains(hk) {
                seen_keys.push(hk.clone());
            }
        }

        for hk in seen_keys {
            let spec = lookup_quota_spec(&hk);
            let window_secs = spec.map(|s| s.window_seconds).unwrap_or(86_400);
            let soft_limit = spec.map(|s| s.soft_limit_bytes).unwrap_or(0);
            let label = spec
                .map(|s| s.label.to_string())
                .unwrap_or_else(|| hk.clone());
            let scope = spec
                .map(|s| s.scope.to_string())
                .unwrap_or_else(|| {
                    if is_ip_scoped_quota_host(&hk) {
                        "ip".into()
                    } else {
                        "global".into()
                    }
                });
            let note = spec.map(|s| s.note.to_string()).unwrap_or_default();

            let used = self
                .db
                .sum_quota_bytes(&hk, now - window_secs as f64)
                .unwrap_or(0);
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

            for ((mhk, rid), (reset_at, reason, exact)) in map.iter() {
                if mhk != &hk || *reset_at <= now {
                    continue;
                }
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
            next_reset_seconds: if next_reset == u64::MAX { 0 } else { next_reset },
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
        assert_eq!(host_key_from_url("https://s2.fileq.net/d/xyz/test.rar"), "fileq");
        assert_eq!(host_key_from_url("https://drive.usercontent.google.com/download?id=1"), "gdrive");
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
        assert!(qt_reloaded.is_route_cooling("katfile", "direct_ipv6").is_none());
        // Proxy route cooldown and global-cap host cooldown MUST survive
        assert!(qt_reloaded.is_route_cooling("fileq", "proxy_abc").is_some());
        assert!(qt_reloaded.is_route_cooling("gdrive", "direct").is_some());
    }
}
