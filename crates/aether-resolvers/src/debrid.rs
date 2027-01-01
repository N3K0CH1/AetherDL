// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Optional Debrid multi-hoster unrestriction across all 5 providers:
//! Real-Debrid, AllDebrid, TorBox, Debrid-Link, and Premiumize.
//!
//! Enforces:
//! - Single-flight per-(provider, key_sig) domain-list cache (3600s OK / 120s error TTL)
//! - HTTP 429 retry honoring `Retry-After` clamped to `[0.8s, 4.0s]`
//! - SSRF validation (`is_valid_remote_http_url`) on every returned direct URL
//! - Full API key + proxy credential redaction in all error messages
//! - `trust_env_proxy = false` so ambient proxy env vars never trigger Debrid IP bans

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aether_core::models::{GrabbedItem, infer_category, unix_now_f64};
use aether_core::quotas::host_key_from_url;
use aether_core::security::{
    is_valid_remote_http_url, normalize_host_dots, redact_proxy_secrets, sanitize_filename,
};
use aether_net::DEFAULT_USER_AGENT;
use aether_net::client::{HttpClientConfig, filename_from_url, get_or_build_http_client};
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use parking_lot::Mutex as SyncMutex;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

use crate::{DEBRID_ONLY_DOMAINS, host_matches_domain};

const DOMAINS_TTL_OK: Duration = Duration::from_secs(3600);
const DOMAINS_TTL_ERR: Duration = Duration::from_secs(120);
const MAX_DEBRID_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const ALLDEBRID_DELAYED_POLL_ATTEMPTS: usize = 8;
const ALLDEBRID_DELAYED_POLL_INTERVAL: Duration = Duration::from_secs(1);
const TORBOX_POLL_ATTEMPTS: usize = 10;
const TORBOX_POLL_INTERVAL: Duration = Duration::from_millis(500);

async fn read_debrid_text(resp: wreq::Response) -> Result<String, String> {
    crate::try_read_bounded_text(resp, MAX_DEBRID_RESPONSE_BYTES)
        .await
        .map_err(|e| e.to_string())
}

async fn read_debrid_json_or_null(resp: wreq::Response) -> Result<Value, String> {
    let body = read_debrid_text(resp).await?;
    Ok(serde_json::from_str::<Value>(&body).unwrap_or(Value::Null))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebridAccountStatus {
    pub ok: bool,
    pub username: String,
    pub message: String,
}

fn provider_label(prov: &str) -> &'static str {
    match prov {
        "realdebrid" => "Real-Debrid",
        "alldebrid" => "AllDebrid",
        "torbox" => "TorBox",
        "debridlink" => "Debrid-Link",
        "premiumize" => "Premiumize",
        _ => "Debrid",
    }
}

pub(crate) fn provider_api_base_url(provider: &str) -> &'static str {
    match provider.trim().to_ascii_lowercase().as_str() {
        "realdebrid" => "https://api.real-debrid.com/",
        "alldebrid" => "https://api.alldebrid.com/",
        "torbox" => "https://api.torbox.app/",
        "debridlink" => "https://debrid-link.com/",
        "premiumize" => "https://www.premiumize.me/",
        _ => "https://api.real-debrid.com/",
    }
}

/// Return true if `url`'s host is one of the 30 CAPTCHA/paywall-locked Debrid-only domains.
pub fn is_debrid_only_host(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let norm = normalize_host_dots(host);
    DEBRID_ONLY_DOMAINS
        .iter()
        .any(|dom| host_matches_domain(&norm, dom))
}

/// Redact Debrid API keys and proxy credentials from any error/status string.
pub fn redact_debrid_secret(text: &str, api_key: &str, proxy_url: Option<&str>) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut extras = Vec::new();
    let trimmed_key = api_key.trim();
    if !trimmed_key.is_empty() {
        extras.push(trimmed_key.to_string());
    }
    if let Some(pu) = proxy_url
        && let Ok(parsed) = Url::parse(pu)
        && let Some(pw) = parsed.password()
    {
        extras.push(pw.to_string());
    }
    redact_proxy_secrets(text, &extras)
}

fn build_debrid_http_config(
    proxy_url: Option<&str>,
    local_address: Option<&str>,
) -> Result<HttpClientConfig, String> {
    let validated_proxy = crate::resolve_validated_proxy("", proxy_url).map_err(|_| {
        "Invalid proxy URL configured for Debrid (refusing fail-open direct fallback)".to_string()
    })?;
    let eff_local = if validated_proxy.is_some() {
        None
    } else {
        local_address
            .map(str::trim)
            .map(|s| s.trim_matches(|c| c == '[' || c == ']'))
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    Ok(HttpClientConfig {
        proxy_url: validated_proxy,
        local_address: eff_local,
        connect_timeout: Duration::from_secs(8),
        read_timeout: Some(Duration::from_secs(20)),
        timeout: Some(Duration::from_secs(20)),
        chrome_tls: false,
        identity_encoding: false,
        trust_env_proxy: false,
        pool_max_idle_per_host: 8,
        ..HttpClientConfig::default()
    })
}

fn get_or_build_debrid_client(
    proxy_url: Option<&str>,
    local_address: Option<&str>,
) -> Result<wreq::Client, String> {
    let cfg = build_debrid_http_config(proxy_url, local_address)?;
    get_or_build_http_client(&cfg).map_err(|e| e.to_string())
}

fn build_debrid_client(
    _timeout_secs: u64,
    proxy_url: Option<&str>,
    local_address: Option<&str>,
) -> Result<wreq::Client, String> {
    get_or_build_debrid_client(proxy_url, local_address)
}

// ── Single-Flight Domain Cache ─────────────────────────────────────────────────────────────

type DomainCacheKey = (String, String);

struct DomainCacheState {
    entries: HashMap<DomainCacheKey, (Instant, Arc<HashSet<String>>)>,
    locks: HashMap<DomainCacheKey, Arc<AsyncMutex<()>>>,
}

fn domain_cache() -> &'static SyncMutex<DomainCacheState> {
    static CACHE: OnceLock<SyncMutex<DomainCacheState>> = OnceLock::new();
    CACHE.get_or_init(|| {
        SyncMutex::new(DomainCacheState {
            entries: HashMap::new(),
            locks: HashMap::new(),
        })
    })
}

/// Clear all cached Debrid provider domain lists (e.g. when provider or API key changes).
pub fn invalidate_domain_cache() {
    let mut guard = domain_cache().lock();
    guard.entries.clear();
    guard.locks.clear();
}

fn extract_domain_strings(val: &Value, out: &mut HashSet<String>) {
    match val {
        Value::Array(arr) => {
            for entry in arr {
                match entry {
                    Value::String(s) => {
                        let d = s.trim().to_ascii_lowercase();
                        let d = d.trim_start_matches('.');
                        if !d.is_empty() && d.contains('.') && !d.contains(' ') {
                            out.insert(d.to_string());
                        }
                    }
                    Value::Object(map) => {
                        for key in ["domains", "domain", "host", "name"] {
                            if let Some(v) = map.get(key) {
                                extract_domain_strings(v, out);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let d = k.trim().to_ascii_lowercase();
                let d = d.trim_start_matches('.');
                if !d.is_empty() && d.contains('.') && !d.contains(' ') {
                    out.insert(d.to_string());
                }
                if v.is_array() || v.is_object() {
                    extract_domain_strings(v, out);
                }
            }
        }
        Value::String(s) => {
            let d = s.trim().to_ascii_lowercase();
            let d = d.trim_start_matches('.');
            if !d.is_empty() && d.contains('.') && !d.contains(' ') {
                out.insert(d.to_string());
            }
        }
        _ => {}
    }
}

/// Return cached set of supported hoster domains for `provider` (3600s OK / 120s ERR TTL, single-flight).
pub async fn get_provider_domains(
    provider: &str,
    api_key: &str,
    proxy_url: Option<&str>,
) -> Arc<HashSet<String>> {
    get_provider_domains_with_local_address(provider, api_key, proxy_url, None).await
}

/// Return cached set of supported hoster domains for `provider`, binding direct requests
/// to `local_address` when no proxy is active.
pub async fn get_provider_domains_with_local_address(
    provider: &str,
    api_key: &str,
    proxy_url: Option<&str>,
    local_address: Option<&str>,
) -> Arc<HashSet<String>> {
    let prov = provider.trim().to_ascii_lowercase();
    let key = api_key.trim();
    if prov.is_empty() || prov == "none" {
        return Arc::new(HashSet::new());
    }
    if matches!(prov.as_str(), "premiumize" | "torbox") && key.is_empty() {
        return Arc::new(HashSet::new());
    }

    let key_sig = if matches!(prov.as_str(), "premiumize" | "torbox") {
        let digest = hex::encode(Sha256::digest(key.as_bytes()));
        digest[..16].to_string()
    } else {
        String::new()
    };
    let cache_key = (prov.clone(), key_sig);

    let fetch_lock = {
        let mut guard = domain_cache().lock();
        if let Some((ts, doms)) = guard.entries.get(&cache_key) {
            let ttl = if doms.is_empty() {
                DOMAINS_TTL_ERR
            } else {
                DOMAINS_TTL_OK
            };
            if ts.elapsed() < ttl {
                return Arc::clone(doms);
            }
        }
        guard
            .locks
            .entry(cache_key.clone())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    };

    let _single_flight = fetch_lock.lock().await;

    // Double-check after acquiring per-key single-flight lock
    {
        let guard = domain_cache().lock();
        if let Some((ts, doms)) = guard.entries.get(&cache_key) {
            let ttl = if doms.is_empty() {
                DOMAINS_TTL_ERR
            } else {
                DOMAINS_TTL_OK
            };
            if ts.elapsed() < ttl {
                return Arc::clone(doms);
            }
        }
    }

    let mut domains = HashSet::new();
    if let Ok(client) = build_debrid_client(4, proxy_url, local_address) {
        let req_timeout = Duration::from_secs(4);
        let mut base_hdrs = HeaderMap::new();
        base_hdrs.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));

        match prov.as_str() {
            "realdebrid" => {
                if let Ok(r) = client
                    .get("https://api.real-debrid.com/rest/1.0/hosts/domains")
                    .headers(base_hdrs)
                    .timeout(req_timeout)
                    .send()
                    .await
                    && r.status().as_u16() == 200
                    && let Ok(body) = read_debrid_text(r).await
                    && let Ok(val) = serde_json::from_str::<Value>(&body)
                {
                    extract_domain_strings(&val, &mut domains);
                }
            }
            "alldebrid" => {
                if let Ok(r) = client
                    .get("https://api.alldebrid.com/v4/hosts/domains?agent=AetherDL")
                    .headers(base_hdrs)
                    .timeout(req_timeout)
                    .send()
                    .await
                    && r.status().as_u16() == 200
                    && let Ok(body) = read_debrid_text(r).await
                    && let Ok(val) = serde_json::from_str::<Value>(&body)
                    && val.get("status").and_then(Value::as_str) == Some("success")
                    && let Some(hosts) = val.pointer("/data/hosts")
                {
                    extract_domain_strings(hosts, &mut domains);
                }
            }
            "debridlink" => {
                if let Ok(r) = client
                    .get("https://debrid-link.com/api/v2/downloader/domains")
                    .headers(base_hdrs)
                    .timeout(req_timeout)
                    .send()
                    .await
                    && r.status().as_u16() == 200
                    && let Ok(body) = read_debrid_text(r).await
                    && let Ok(val) = serde_json::from_str::<Value>(&body)
                    && val.get("success").and_then(Value::as_bool) == Some(true)
                    && let Some(v) = val.get("value")
                {
                    extract_domain_strings(v, &mut domains);
                }
            }
            "premiumize" if !key.is_empty() => {
                let url = format!(
                    "https://www.premiumize.me/api/services/list?apikey={}",
                    utf8_percent_encode(key, NON_ALPHANUMERIC)
                );
                if let Ok(r) = client
                    .get(&url)
                    .headers(base_hdrs)
                    .timeout(req_timeout)
                    .send()
                    .await
                    && r.status().as_u16() == 200
                    && let Ok(body) = read_debrid_text(r).await
                    && let Ok(val) = serde_json::from_str::<Value>(&body)
                    && let Some(ddl) = val.get("directdl")
                {
                    extract_domain_strings(ddl, &mut domains);
                }
            }
            "torbox" if !key.is_empty() => {
                if let Ok(hv) = HeaderValue::from_str(&format!("Bearer {key}")) {
                    base_hdrs.insert(AUTHORIZATION, hv);
                    if let Ok(r) = client
                        .get("https://api.torbox.app/v1/api/webdl/hosters")
                        .headers(base_hdrs)
                        .timeout(req_timeout)
                        .send()
                        .await
                        && r.status().as_u16() == 200
                        && let Ok(body) = read_debrid_text(r).await
                        && let Ok(val) = serde_json::from_str::<Value>(&body)
                        && val.get("success").and_then(Value::as_bool) == Some(true)
                        && let Some(data) = val.get("data")
                    {
                        extract_domain_strings(data, &mut domains);
                    }
                }
            }
            _ => {}
        }
    }

    let arc_doms = Arc::new(domains);
    let now = Instant::now();
    let mut guard = domain_cache().lock();
    if arc_doms.is_empty()
        && let Some((prev_ts, prev_doms)) = guard.entries.get(&cache_key)
        && !prev_doms.is_empty()
        && prev_ts.elapsed() < DOMAINS_TTL_OK
    {
        return Arc::clone(prev_doms);
    }
    // Avoid poisoning the global domain cache when a transient proxy failure returns empty
    let has_proxy = proxy_url.map(str::trim).is_some_and(|s| !s.is_empty());
    if !arc_doms.is_empty() || !has_proxy {
        guard
            .entries
            .insert(cache_key, (now, Arc::clone(&arc_doms)));
    }
    arc_doms
}

/// Return `Some(true)` if `url`'s host is supported by `provider`, `Some(false)` if not,
/// or `None` when the provider domain list could not be retrieved.
pub async fn is_debrid_supported_host(
    raw_url: &str,
    provider: &str,
    api_key: &str,
    proxy_url: Option<&str>,
) -> Option<bool> {
    is_debrid_supported_host_with_local_address(raw_url, provider, api_key, proxy_url, None).await
}

/// Return `Some(true)` if `url`'s host is supported by `provider`, binding direct domain-list
/// lookups to `local_address` when unproxied.
pub async fn is_debrid_supported_host_with_local_address(
    raw_url: &str,
    provider: &str,
    api_key: &str,
    proxy_url: Option<&str>,
    local_address: Option<&str>,
) -> Option<bool> {
    let doms =
        get_provider_domains_with_local_address(provider, api_key, proxy_url, local_address).await;
    if !doms.is_empty() {
        let host = Url::parse(raw_url)
            .ok()
            .and_then(|u| u.host_str().map(normalize_host_dots))
            .unwrap_or_default();
        if host.is_empty() {
            return Some(false);
        }
        return Some(doms.iter().any(|d| host_matches_domain(&host, d)));
    }
    if is_debrid_only_host(raw_url) {
        return Some(true);
    }
    None
}

// ── Account Testing ────────────────────────────────────────────────────────────────────────

/// Verify an API key against Real-Debrid, AllDebrid, TorBox, Debrid-Link, or Premiumize.
pub async fn test_account(
    provider: &str,
    api_key: &str,
    proxy_url: Option<&str>,
) -> DebridAccountStatus {
    test_account_with_local_address(provider, api_key, proxy_url, None).await
}

/// Verify an API key against a Debrid provider, binding direct requests to `local_address`
/// when unproxied.
pub async fn test_account_with_local_address(
    provider: &str,
    api_key: &str,
    proxy_url: Option<&str>,
    local_address: Option<&str>,
) -> DebridAccountStatus {
    let prov = provider.trim().to_ascii_lowercase();
    let key = api_key.trim();
    if prov.is_empty() || prov == "none" || key.is_empty() {
        return DebridAccountStatus {
            ok: false,
            username: String::new(),
            message: "Select a provider and enter an API key.".into(),
        };
    }

    let client = match build_debrid_client(12, proxy_url, local_address) {
        Ok(c) => c,
        Err(e) => {
            return DebridAccountStatus {
                ok: false,
                username: String::new(),
                message: format!(
                    "Debrid check failed: {}",
                    redact_debrid_secret(&e, key, proxy_url)
                ),
            };
        }
    };

    let bearer_hdrs = |k: &str| -> Result<HeaderMap, String> {
        let mut h = HeaderMap::new();
        h.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));
        let hv = HeaderValue::from_str(&format!("Bearer {k}"))
            .map_err(|_| "Invalid API key characters".to_string())?;
        h.insert(AUTHORIZATION, hv);
        Ok(h)
    };

    let req_timeout = Duration::from_secs(12);
    let res: Result<DebridAccountStatus, String> = async {
        match prov.as_str() {
            "realdebrid" => {
                let r = client
                    .get("https://api.real-debrid.com/rest/1.0/user")
                    .headers(bearer_hdrs(key)?)
                    .timeout(req_timeout)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                let code = r.status().as_u16();
                if code != 200 {
                    return Ok(DebridAccountStatus {
                        ok: false,
                        username: String::new(),
                        message: format!("Real-Debrid rejected key (HTTP {code})."),
                    });
                }
                let d: Value = read_debrid_json_or_null(r).await?;
                let user = d.get("username").and_then(Value::as_str).unwrap_or("user");
                let ptype = d.get("type").and_then(Value::as_str).unwrap_or("free");
                Ok(DebridAccountStatus {
                    ok: true,
                    username: user.to_string(),
                    message: format!("Connected as {user} ({ptype})"),
                })
            }
            "alldebrid" => {
                let r = client
                    .get("https://api.alldebrid.com/v4/user?agent=AetherDL")
                    .headers(bearer_hdrs(key)?)
                    .timeout(req_timeout)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                let code = r.status().as_u16();
                let d: Value = read_debrid_json_or_null(r).await?;
                if code != 200 || d.get("status").and_then(Value::as_str) != Some("success") {
                    let err = d
                        .pointer("/error/message")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("HTTP {code}"));
                    return Ok(DebridAccountStatus {
                        ok: false,
                        username: String::new(),
                        message: redact_debrid_secret(&err, key, proxy_url),
                    });
                }
                let user = d
                    .pointer("/data/user/username")
                    .and_then(Value::as_str)
                    .unwrap_or("user");
                let prem = if d
                    .pointer("/data/user/isPremium")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    "Premium"
                } else {
                    "Free"
                };
                Ok(DebridAccountStatus {
                    ok: true,
                    username: user.to_string(),
                    message: format!("Connected as {user} ({prem})"),
                })
            }
            "torbox" => {
                let r = client
                    .get("https://api.torbox.app/v1/api/user/me")
                    .headers(bearer_hdrs(key)?)
                    .timeout(req_timeout)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                let code = r.status().as_u16();
                let d: Value = read_debrid_json_or_null(r).await?;
                if code != 200 || d.get("success").and_then(Value::as_bool) != Some(true) {
                    let err = d
                        .get("detail")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("Invalid TorBox key (HTTP {code})"));
                    return Ok(DebridAccountStatus {
                        ok: false,
                        username: String::new(),
                        message: redact_debrid_secret(&err, key, proxy_url),
                    });
                }
                let email = d
                    .pointer("/data/email")
                    .and_then(Value::as_str)
                    .unwrap_or("TorBox user");
                Ok(DebridAccountStatus {
                    ok: true,
                    username: email.to_string(),
                    message: format!("Connected as {email}"),
                })
            }
            "debridlink" => {
                let r = client
                    .get("https://debrid-link.com/api/v2/account/infos")
                    .headers(bearer_hdrs(key)?)
                    .timeout(req_timeout)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                let code = r.status().as_u16();
                let d: Value = read_debrid_json_or_null(r).await?;
                if code != 200 || d.get("success").and_then(Value::as_bool) != Some(true) {
                    let err = d
                        .get("error")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("HTTP {code}"));
                    return Ok(DebridAccountStatus {
                        ok: false,
                        username: String::new(),
                        message: redact_debrid_secret(
                            &format!("Debrid-Link rejected key ({err})."),
                            key,
                            proxy_url,
                        ),
                    });
                }
                let val = d.get("value").unwrap_or(&Value::Null);
                let user = val
                    .get("username")
                    .or_else(|| val.get("email"))
                    .and_then(Value::as_str)
                    .unwrap_or("user");
                let is_prem = val.get("premium").and_then(Value::as_bool).unwrap_or(false)
                    || json_u64(val.get("accountType")) >= 1
                    || json_u64(val.get("premiumLeft")) > 0;
                let tier = if is_prem { "Premium" } else { "Free" };
                Ok(DebridAccountStatus {
                    ok: true,
                    username: user.to_string(),
                    message: format!("Connected as {user} ({tier})"),
                })
            }
            "premiumize" => {
                let url = format!(
                    "https://www.premiumize.me/api/account/info?apikey={}",
                    utf8_percent_encode(key, NON_ALPHANUMERIC)
                );
                let mut h = HeaderMap::new();
                h.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));
                let r = client
                    .get(&url)
                    .headers(h)
                    .timeout(req_timeout)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                let code = r.status().as_u16();
                let d: Value = read_debrid_json_or_null(r).await?;
                if code != 200 || d.get("status").and_then(Value::as_str) != Some("success") {
                    let err = d
                        .get("message")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("HTTP {code}"));
                    return Ok(DebridAccountStatus {
                        ok: false,
                        username: String::new(),
                        message: redact_debrid_secret(
                            &format!("Premiumize rejected key ({err})."),
                            key,
                            proxy_url,
                        ),
                    });
                }
                let cid = d
                    .get("customer_id")
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        Value::Number(n) => n.to_string(),
                        _ => "user".into(),
                    })
                    .unwrap_or_else(|| "user".into());
                let prem_until = json_f64(d.get("premium_until"));
                let tier = if prem_until > unix_now_f64() {
                    "Premium"
                } else {
                    "Free"
                };
                Ok(DebridAccountStatus {
                    ok: true,
                    username: cid.clone(),
                    message: format!("Connected as {cid} ({tier})"),
                })
            }
            _ => Ok(DebridAccountStatus {
                ok: false,
                username: String::new(),
                message: format!("Unknown provider: {provider}"),
            }),
        }
    }
    .await;

    match res {
        Ok(st) => st,
        Err(e) => DebridAccountStatus {
            ok: false,
            username: String::new(),
            message: format!(
                "Debrid check failed: {}",
                redact_debrid_secret(&e, key, proxy_url)
            ),
        },
    }
}

// ── Unrestriction with 429 Retry & SSRF Validation ─────────────────────────────────────────

/// Compute the 429 retry wait duration honoring `Retry-After` clamped to `[0.8s, 4.0s]`.
pub fn clamp_429_retry_after(header_val: Option<&str>) -> Duration {
    let parsed = header_val
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0);
    let secs = match parsed {
        Some(v) => v.clamp(0.8, 4.0),
        None => 1.5,
    };
    Duration::from_secs_f64(secs)
}

async fn send_with_429_retry<F, Fut>(mut make_req: F) -> Result<wreq::Response, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<wreq::Response, wreq::Error>>,
{
    let resp = make_req().await.map_err(|e| e.to_string())?;
    if resp.status().as_u16() == 429 {
        let ra = resp
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let wait = clamp_429_retry_after(ra.as_deref());
        tokio::time::sleep(wait).await;
        return make_req().await.map_err(|e| e.to_string());
    }
    Ok(resp)
}

fn json_u64(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
            .unwrap_or(0),
        Some(Value::String(s)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite() && *f >= 0.0)
            .map(|f| f as u64)
            .unwrap_or(0),
        _ => 0,
    }
}

fn json_f64(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn json_str_id(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn encode_form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                utf8_percent_encode(k, NON_ALPHANUMERIC),
                utf8_percent_encode(v, NON_ALPHANUMERIC)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Validate a direct download URL returned by a Debrid provider against SSRF/internal hosts.
pub fn validate_debrid_direct_url(direct: &str, provider_label_str: &str) -> Result<(), String> {
    if direct.trim().is_empty() {
        return Err(format!(
            "{provider_label_str}: Provider did not return a direct download URL"
        ));
    }
    if !is_valid_remote_http_url(direct) {
        return Err(format!(
            "{provider_label_str}: Provider returned an invalid or unsafe download URL"
        ));
    }
    Ok(())
}

/// Resolve a filehost link through the configured Debrid provider.
///
/// Returns `None` when `provider` is `"none"` or `api_key` is empty; otherwise returns
/// a ready or error `GrabbedItem` with secrets redacted and direct URL SSRF-validated.
pub async fn unrestrict_link(
    provider: &str,
    api_key: &str,
    url: &str,
    proxy_url: Option<&str>,
) -> Option<GrabbedItem> {
    unrestrict_link_with_local_address(provider, api_key, url, proxy_url, None).await
}

/// Resolve a filehost link through the configured Debrid provider, binding direct API requests
/// to `local_address` when unproxied.
pub async fn unrestrict_link_with_local_address(
    provider: &str,
    api_key: &str,
    url: &str,
    proxy_url: Option<&str>,
    local_address: Option<&str>,
) -> Option<GrabbedItem> {
    let prov = provider.trim().to_ascii_lowercase();
    let key = api_key.trim();
    if prov.is_empty() || prov == "none" || key.is_empty() {
        return None;
    }

    let label = provider_label(&prov);
    let outcome: Result<(String, String, u64), String> = async {
        let client = build_debrid_client(18, proxy_url, local_address)?;
        let req_timeout = Duration::from_secs(18);
        let make_bearer = |content_type: Option<&'static str>| -> Result<HeaderMap, String> {
            let mut h = HeaderMap::new();
            h.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));
            let hv = HeaderValue::from_str(&format!("Bearer {key}"))
                .map_err(|_| "Invalid API key characters".to_string())?;
            h.insert(AUTHORIZATION, hv);
            if let Some(ct) = content_type {
                h.insert(CONTENT_TYPE, HeaderValue::from_static(ct));
            }
            Ok(h)
        };

        let mut direct: String;
        let mut fname = String::new();
        let mut size: u64 = 0;

        match prov.as_str() {
            "realdebrid" => {
                let hdrs = make_bearer(Some("application/x-www-form-urlencoded"))?;
                let body = encode_form(&[("link", url)]);
                let r = send_with_429_retry(|| {
                    client
                        .post("https://api.real-debrid.com/rest/1.0/unrestrict/link")
                        .headers(hdrs.clone())
                        .body(body.clone())
                        .timeout(req_timeout)
                        .send()
                })
                .await?;
                let status = r.status().as_u16();
                let raw_text = read_debrid_text(r).await?;
                let d: Value = serde_json::from_str(&raw_text).unwrap_or(Value::Null);
                if status != 200 {
                    let err = d
                        .get("error")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            if raw_text.is_empty() {
                                format!("HTTP {status}")
                            } else {
                                raw_text.chars().take(160).collect()
                            }
                        });
                    return Err(format!("Real-Debrid: {err}"));
                }
                direct = d
                    .get("download")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if let Some(raw_fn) = d.get("filename").and_then(Value::as_str)
                    && !raw_fn.trim().is_empty()
                {
                    fname = sanitize_filename(raw_fn);
                }
                size = json_u64(d.get("filesize"));
            }

            "alldebrid" => {
                let hdrs = make_bearer(None)?;
                let unlock_url = format!(
                    "https://api.alldebrid.com/v4/link/unlock?agent=AetherDL&link={}",
                    utf8_percent_encode(url, NON_ALPHANUMERIC)
                );
                let r = send_with_429_retry(|| {
                    client
                        .get(&unlock_url)
                        .headers(hdrs.clone())
                        .timeout(req_timeout)
                        .send()
                })
                .await?;
                let status = r.status().as_u16();
                let d: Value = read_debrid_json_or_null(r).await?;
                if status != 200 || d.get("status").and_then(Value::as_str) != Some("success") {
                    let err = d
                        .pointer("/error/message")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("HTTP {status}"));
                    return Err(format!("AllDebrid: {err}"));
                }
                let info = d.get("data").unwrap_or(&Value::Null);
                direct = info
                    .get("link")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if let Some(raw_fn) = info.get("filename").and_then(Value::as_str)
                    && !raw_fn.trim().is_empty()
                {
                    fname = sanitize_filename(raw_fn);
                }
                size = json_u64(info.get("filesize"));

                if direct.is_empty()
                    && let Some(delayed_id) = json_str_id(info.get("delayed"))
                {
                    let delayed_url = format!(
                        "https://api.alldebrid.com/v4/link/delayed?agent=AetherDL&id={}",
                        utf8_percent_encode(&delayed_id, NON_ALPHANUMERIC)
                    );
                    for _ in 0..ALLDEBRID_DELAYED_POLL_ATTEMPTS {
                        tokio::time::sleep(ALLDEBRID_DELAYED_POLL_INTERVAL).await;
                        let dr = send_with_429_retry(|| {
                            client
                                .get(&delayed_url)
                                .headers(hdrs.clone())
                                .timeout(req_timeout)
                                .send()
                        })
                        .await?;
                        let ds = dr.status().as_u16();
                        let dd: Value = read_debrid_json_or_null(dr).await?;
                        if ds != 200 || dd.get("status").and_then(Value::as_str) == Some("error") {
                            let err = dd
                                .pointer("/error/message")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                                .unwrap_or_else(|| format!("HTTP {ds}"));
                            return Err(format!("AllDebrid: {err}"));
                        }
                        let ddata = dd.get("data").unwrap_or(&Value::Null);
                        let dstat = json_u64(ddata.get("status"));
                        if dstat == 2
                            && let Some(lnk) = ddata.get("link").and_then(Value::as_str)
                            && !lnk.is_empty()
                        {
                            direct = lnk.to_string();
                            if fname.is_empty()
                                && let Some(rf) = ddata.get("filename").and_then(Value::as_str)
                                && !rf.trim().is_empty()
                            {
                                fname = sanitize_filename(rf);
                            }
                            if size == 0 {
                                size = json_u64(ddata.get("filesize"));
                            }
                            break;
                        }
                        if dstat == 3 || dstat == 4 {
                            return Err("AllDebrid: Delayed link failed on host".into());
                        }
                    }
                    if direct.is_empty() {
                        return Err(
                            "AllDebrid: Link is still preparing on host — retry in a moment."
                                .into(),
                        );
                    }
                }
            }

            "torbox" => {
                // Step 1: Create web download
                let form_hdrs = make_bearer(Some("application/x-www-form-urlencoded"))?;
                let get_hdrs = make_bearer(None)?;
                let body = encode_form(&[("link", url)]);
                let r = send_with_429_retry(|| {
                    client
                        .post("https://api.torbox.app/v1/api/webdl/createwebdownload")
                        .headers(form_hdrs.clone())
                        .body(body.clone())
                        .timeout(req_timeout)
                        .send()
                })
                .await?;
                let status = r.status().as_u16();
                let d: Value = read_debrid_json_or_null(r).await?;
                if status != 200 || d.get("success").and_then(Value::as_bool) != Some(true) {
                    let err = d
                        .get("detail")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("HTTP {status}"));
                    return Err(format!("TorBox: {err}"));
                }
                let Some(wid) = json_str_id(d.pointer("/data/webdownload_id")) else {
                    return Err("TorBox: API did not return a webdownload_id for this link".into());
                };

                // Step 2: Poll mylist until ready
                let mut ready = false;
                let mut file_id: Option<String> = None;
                let poll_url = format!(
                    "https://api.torbox.app/v1/api/webdl/mylist?id={}&bypass_cache=true",
                    utf8_percent_encode(&wid, NON_ALPHANUMERIC)
                );
                for attempt in 0..TORBOX_POLL_ATTEMPTS {
                    let my_resp = send_with_429_retry(|| {
                        client
                            .get(&poll_url)
                            .headers(get_hdrs.clone())
                            .timeout(req_timeout)
                            .send()
                    })
                    .await?;
                    let ms = my_resp.status().as_u16();
                    let my_r: Value = read_debrid_json_or_null(my_resp).await?;
                    if matches!(ms, 401 | 403 | 404) {
                        let err = my_r
                            .get("detail")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("HTTP {ms}"));
                        return Err(format!("TorBox: {err}"));
                    }
                    let w_item: Option<&Value> = match my_r.get("data") {
                        Some(Value::Array(arr)) => arr
                            .iter()
                            .find(|c| json_str_id(c.get("id")).as_deref() == Some(wid.as_str()))
                            .or_else(|| {
                                if arr.len() == 1
                                    && arr[0].is_object()
                                    && arr[0].get("id").is_none()
                                {
                                    Some(&arr[0])
                                } else {
                                    None
                                }
                            }),
                        Some(obj @ Value::Object(_)) => Some(obj),
                        _ => None,
                    };
                    if let Some(item) = w_item {
                        if let Some(files) = item.get("files").and_then(Value::as_array)
                            && let Some(best_f) = files
                                .iter()
                                .filter(|f| f.is_object())
                                .max_by_key(|f| json_u64(f.get("size")))
                        {
                            if let Some(fid) = json_str_id(best_f.get("id")) {
                                file_id = Some(fid);
                            }
                            if let Some(raw_fn) = best_f
                                .get("short_name")
                                .or_else(|| best_f.get("name"))
                                .and_then(Value::as_str)
                                && !raw_fn.trim().is_empty()
                            {
                                fname = sanitize_filename(raw_fn);
                            }
                            let fsz = json_u64(best_f.get("size"));
                            if fsz > 0 {
                                size = fsz;
                            }
                        }
                        if fname.is_empty()
                            && let Some(raw_fn) = item.get("name").and_then(Value::as_str)
                            && !raw_fn.trim().is_empty()
                        {
                            fname = sanitize_filename(raw_fn);
                        }
                        if size == 0 {
                            size = json_u64(item.get("size"));
                        }
                        let state_low = item
                            .get("download_state")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if state_low.contains("error") || state_low.contains("fail") {
                            return Err("TorBox: Web download failed".into());
                        }
                        let dl_present = item
                            .get("download_present")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        if dl_present
                            || matches!(
                                state_low.as_str(),
                                "cached" | "completed" | "ready" | "uploading"
                            )
                        {
                            ready = true;
                            break;
                        }
                    }
                    if attempt + 1 < TORBOX_POLL_ATTEMPTS {
                        tokio::time::sleep(TORBOX_POLL_INTERVAL).await;
                    }
                }
                if !ready {
                    return Err(
                        "TorBox: Web download still preparing — try again in a few seconds.".into(),
                    );
                }

                // Step 3: Request final direct download URL
                let mut req_url = format!(
                    "https://api.torbox.app/v1/api/webdl/requestdl?token={}&web_id={}",
                    utf8_percent_encode(key, NON_ALPHANUMERIC),
                    utf8_percent_encode(&wid, NON_ALPHANUMERIC)
                );
                if let Some(ref fid) = file_id {
                    req_url.push_str(&format!(
                        "&file_id={}",
                        utf8_percent_encode(fid, NON_ALPHANUMERIC)
                    ));
                }
                let dl_resp = send_with_429_retry(|| {
                    client
                        .get(&req_url)
                        .headers(get_hdrs.clone())
                        .timeout(req_timeout)
                        .send()
                })
                .await?;
                let dls = dl_resp.status().as_u16();
                let dl_r: Value = read_debrid_json_or_null(dl_resp).await?;
                if dls != 200 || dl_r.get("success").and_then(Value::as_bool) != Some(true) {
                    let err = dl_r
                        .get("detail")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("HTTP {dls}"));
                    return Err(format!("TorBox: {err}"));
                }
                direct = dl_r
                    .get("data")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
            }

            "debridlink" => {
                let hdrs = make_bearer(Some("application/json"))?;
                let body = serde_json::json!({ "url": url }).to_string();
                let r = send_with_429_retry(|| {
                    client
                        .post("https://debrid-link.com/api/v2/downloader/add")
                        .headers(hdrs.clone())
                        .body(body.clone())
                        .timeout(req_timeout)
                        .send()
                })
                .await?;
                let status = r.status().as_u16();
                let d: Value = read_debrid_json_or_null(r).await?;
                if status != 200 || d.get("success").and_then(Value::as_bool) != Some(true) {
                    let err = d
                        .get("error")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("HTTP {status}"));
                    return Err(format!("Debrid-Link: {err}"));
                }
                let val = match d.get("value") {
                    Some(Value::Array(arr)) => arr.first().unwrap_or(&Value::Null),
                    Some(obj @ Value::Object(_)) => obj,
                    _ => &Value::Null,
                };
                direct = val
                    .get("downloadUrl")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if let Some(raw_fn) = val.get("name").and_then(Value::as_str)
                    && !raw_fn.trim().is_empty()
                {
                    fname = sanitize_filename(raw_fn);
                }
                size = json_u64(val.get("size"));
            }

            "premiumize" => {
                let mut hdrs = HeaderMap::new();
                hdrs.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));
                hdrs.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                );
                let body = encode_form(&[("src", url), ("apikey", key)]);
                let r = send_with_429_retry(|| {
                    client
                        .post("https://www.premiumize.me/api/transfer/directdl")
                        .headers(hdrs.clone())
                        .body(body.clone())
                        .timeout(req_timeout)
                        .send()
                })
                .await?;
                let status = r.status().as_u16();
                let d: Value = read_debrid_json_or_null(r).await?;
                if status != 200 || d.get("status").and_then(Value::as_str) != Some("success") {
                    let err = d
                        .get("message")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("HTTP {status}"));
                    return Err(format!("Premiumize: {err}"));
                }
                direct = d
                    .get("location")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if let Some(raw_fn) = d.get("filename").and_then(Value::as_str)
                    && !raw_fn.trim().is_empty()
                {
                    fname = sanitize_filename(raw_fn);
                }
                size = json_u64(d.get("filesize"));
                if direct.is_empty()
                    && let Some(content) = d.get("content").and_then(Value::as_array)
                    && let Some(best) = content
                        .iter()
                        .filter(|c| {
                            c.is_object()
                                && c.get("link")
                                    .and_then(Value::as_str)
                                    .is_some_and(|s| !s.is_empty())
                        })
                        .max_by_key(|c| json_u64(c.get("size")))
                {
                    direct = best
                        .get("link")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if fname.is_empty()
                        && let Some(p) = best.get("path").and_then(Value::as_str)
                        && !p.trim().is_empty()
                    {
                        fname = sanitize_filename(p);
                    }
                    if size == 0 {
                        size = json_u64(best.get("size"));
                    }
                }
            }

            _ => return Err(format!("Unknown Debrid provider: {provider}")),
        }

        validate_debrid_direct_url(&direct, label)?;
        Ok((direct, fname, size))
    }
    .await;

    match outcome {
        Ok((direct, fname, size)) => {
            let final_name = if fname.is_empty() {
                filename_from_url(&direct, "")
            } else {
                fname
            };
            let mut item = GrabbedItem::ready(url.to_string(), final_name.clone());
            item.resolved_url = direct;
            item.package_name = format!("Debrid ({label})");
            item.size_bytes = size;
            item.engine = "http".into();
            item.host_key = String::new();
            item.category = infer_category(&final_name, "");
            item.formats = vec!["best".into()];
            item.selected_format = "best".into();
            item.supports_range = true;
            item.speed_tier = "debrid".into();
            Some(item)
        }
        Err(err_msg) => {
            let mut item = GrabbedItem::error(
                url.to_string(),
                redact_debrid_secret(&err_msg, key, proxy_url),
                true,
            );
            item.resolved_url = url.to_string();
            item.filename = filename_from_url(url, "");
            item.package_name = format!("Debrid ({label})");
            item.host_key = host_key_from_url(url);
            Some(item)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debrid_only_host_matches_exact_and_subdomains() {
        assert!(is_debrid_only_host(
            "https://rapidgator.net/file/abc/test.rar"
        ));
        assert!(is_debrid_only_host("https://dl.rg.to/file/123"));
        assert!(is_debrid_only_host("https://katfile.cloud/xyz/archive.7z"));
        assert!(is_debrid_only_host("https://fileq.net/abc/pack.zip"));
        assert!(!is_debrid_only_host("https://notrapidgator.net/file/abc"));
        assert!(!is_debrid_only_host("https://mediafire.com/file/abc"));
    }

    #[test]
    fn debrid_ssrf_guard_blocks_internal_and_non_http_urls() {
        assert!(
            validate_debrid_direct_url("https://cdn.real-debrid.com/d/ABC/file.zip", "Real-Debrid")
                .is_ok()
        );
        assert!(validate_debrid_direct_url("http://127.0.0.1:8080/secret", "Real-Debrid").is_err());
        assert!(
            validate_debrid_direct_url("http://169.254.169.254/latest/meta-data/", "AllDebrid")
                .is_err()
        );
        assert!(validate_debrid_direct_url("http://[::ffff:127.0.0.1]/a", "TorBox").is_err());
        assert!(validate_debrid_direct_url("file:///etc/passwd", "Premiumize").is_err());
        assert!(validate_debrid_direct_url("", "Debrid-Link").is_err());
    }

    #[test]
    fn debrid_secret_redaction_masks_api_key_and_proxy_password() {
        let key = "SECRET_DEBRID_KEY_42";
        let raw = "Request failed for https://www.premiumize.me/api/account/info?apikey=SECRET_DEBRID_KEY_42 via socks5h://user:MyP@ss@10.0.0.1:1080";
        let clean = redact_debrid_secret(raw, key, Some("socks5h://user:MyP@ss@10.0.0.1:1080"));
        assert!(!clean.contains("SECRET_DEBRID_KEY_42"));
        assert!(!clean.contains("MyP@ss"));
    }

    #[test]
    fn retry_after_clamps_to_spec_bounds() {
        assert_eq!(clamp_429_retry_after(None), Duration::from_secs_f64(1.5));
        assert_eq!(
            clamp_429_retry_after(Some("0.2")),
            Duration::from_secs_f64(0.8)
        );
        assert_eq!(
            clamp_429_retry_after(Some("2.5")),
            Duration::from_secs_f64(2.5)
        );
        assert_eq!(
            clamp_429_retry_after(Some("30")),
            Duration::from_secs_f64(4.0)
        );
    }

    #[tokio::test]
    async fn build_debrid_client_fails_closed_on_invalid_proxy_url() {
        for bad_proxy in [
            "://bad-proxy",
            "ftp://proxy.example:21",
            "http://proxy.example:99999",
            "http://proxy.example:0",
            "socks5h://bad host:1080",
            "invalid://proxy",
        ] {
            let Err(err) = build_debrid_client(5, Some(bad_proxy), None) else {
                panic!("build_debrid_client must fail closed for {bad_proxy:?}");
            };
            assert!(
                err.contains("Invalid proxy URL configured for Debrid"),
                "expected fail-closed Debrid error for {bad_proxy:?}, got {err:?}"
            );

            // test_account must fail closed without making any network call
            let status = test_account("realdebrid", "FAKE_KEY_123", Some(bad_proxy)).await;
            assert!(!status.ok);
            assert!(
                status
                    .message
                    .contains("Invalid proxy URL configured for Debrid")
            );
            assert!(!status.message.contains("FAKE_KEY_123"));
        }

        // None, empty, whitespace-only, and valid proxies succeed
        assert!(build_debrid_client(5, None, None).is_ok());
        assert!(build_debrid_client(5, Some(""), None).is_ok());
        assert!(build_debrid_client(5, Some("   \t "), None).is_ok());
        assert!(build_debrid_client(5, Some("socks5h://127.0.0.1:1080"), None).is_ok());
        assert!(build_debrid_client(5, Some("http://127.0.0.1:8080"), None).is_ok());
    }

    #[test]
    fn debrid_client_cache_reuses_entries_by_route_and_enforces_bound() {
        // Verify canonical route/config normalization for shared `aether_net::client::get_or_build_http_client`
        let cfg_direct = build_debrid_http_config(None, None).unwrap();
        let cfg_blank = build_debrid_http_config(Some("   "), None).unwrap();
        assert_eq!(cfg_direct.proxy_url, cfg_blank.proxy_url);
        assert_eq!(cfg_direct.local_address, cfg_blank.local_address);
        assert!(!cfg_direct.trust_env_proxy);

        // Local address is normalized (brackets stripped) when direct, and cleared when proxied
        let cfg_local = build_debrid_http_config(None, Some(" [127.0.0.1] ")).unwrap();
        assert_eq!(cfg_local.local_address.as_deref(), Some("127.0.0.1"));
        assert!(cfg_local.proxy_url.is_none());

        let cfg_proxied =
            build_debrid_http_config(Some("  http://127.0.0.1:8080  "), Some("127.0.0.1")).unwrap();
        assert_eq!(
            cfg_proxied.proxy_url.as_deref(),
            Some("http://127.0.0.1:8080/")
        );
        assert!(
            cfg_proxied.local_address.is_none(),
            "proxied Debrid client must not bind direct local_address"
        );

        // Build/reuse clients via the shared bounded HTTP client pool across many routes
        // without asserting fragile global pool counts under parallel test execution.
        assert!(get_or_build_debrid_client(None, None).is_ok());
        assert!(get_or_build_debrid_client(Some("   "), None).is_ok());
        assert!(get_or_build_debrid_client(None, Some("127.0.0.1")).is_ok());
        assert!(get_or_build_debrid_client(Some("http://127.0.0.1:8080"), None).is_ok());
        assert!(get_or_build_debrid_client(Some("  http://127.0.0.1:8080  "), None).is_ok());
        for port in 10000..10024 {
            let pu = format!("http://127.0.0.1:{port}");
            assert!(get_or_build_debrid_client(Some(&pu), None).is_ok());
        }
    }

    #[test]
    fn invalidate_domain_cache_clears_entries_and_locks() {
        {
            let mut guard = domain_cache().lock();
            guard.locks.insert(
                ("realdebrid".into(), "test".into()),
                Arc::new(tokio::sync::Mutex::new(())),
            );
        }
        invalidate_domain_cache();
        let guard = domain_cache().lock();
        assert!(guard.entries.is_empty());
        assert!(guard.locks.is_empty());
    }

    #[test]
    fn extract_domain_strings_preserves_map_shaped_domain_keys_with_object_values() {
        let payload = serde_json::json!({
            "hosts": {
                "rapidgator.net": { "id": "rg", "status": "up" },
                ".1fichier.com": { "id": "1f", "domains": ["alterupload.com"] }
            }
        });
        let mut out = HashSet::new();
        extract_domain_strings(&payload, &mut out);
        assert!(out.contains("rapidgator.net"), "got {out:?}");
        assert!(out.contains("1fichier.com"), "got {out:?}");
        assert!(out.contains("alterupload.com"), "got {out:?}");
        assert!(!out.contains("hosts"), "wrapper key must not be added");
    }
}
