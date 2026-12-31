// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Universal link analyzer, filehoster/cloud/code/gallery resolvers, 5-provider Debrid
//! unrestriction, pure-Rust bencode codec, embedded `librqbit` BitTorrent backend,
//! and external BitTorrent RPC managers for AetherDL 2.0.

pub mod analyzer;
pub mod bencode;
pub mod cloud_shares;
pub mod debrid;
pub mod direct_code;
pub mod filehosters;
pub mod torrent_native;
pub mod torrent_rpc;

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aether_core::models::{AppSettings, GrabbedItem, RouteSpec, infer_category};
use aether_core::proxy::normalize_proxy_url;
use aether_core::quotas::host_key_from_url;
use aether_core::security::{
    can_forward_cookies, is_internal_ip, is_internal_url, is_loopback_url, normalize_host_dots,
    redact_proxy_secrets, registrable_domain, sanitize_filename, validate_http_redirect,
};
use aether_net::client::{
    HttpClientConfig, ManagedCookieJar, ProbeResult, build_http_client, filename_from_url,
    map_wreq_error, parse_content_disposition, parse_content_range, prepare_request_headers,
    probe_http_with_client_guarded, send_with_redirects_guarded,
};
use aether_net::{DEFAULT_USER_AGENT, NetError};
use futures::StreamExt;
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Method, StatusCode};
use percent_encoding::percent_decode_str;
use regex::Regex;
use thiserror::Error;
use url::{Url, form_urlencoded};

pub use analyzer::{
    analyze_url, analyze_with_ytdlp, classify_host_speed, decode_adfly_ysmm, expand_url_pattern,
    extract_media_catalog, extract_urls, is_ad_shortener_host, is_media_host, normalize_share_url,
    pick_thumbnail, replace_media_ext, resolve_grabbed_media_selection, scrape_download_links,
    unwrap_redirect_chain, unwrap_static_redirects, unwrap_static_redirects_checked,
};
pub use bencode::{
    BencodeValue, DEFAULT_PUBLIC_TRACKERS, MAX_BENCODE_DEPTH, MAX_MAGNET_TORRENT_BYTES, MagnetInfo,
    TorrentFileEntry, TorrentMetadataInfo, analyze_torrent_source, bdecode, bencode,
    enrich_magnet_trackers, fetch_magnet_torrent_bytes, inject_trackers_into_torrent,
    is_raw_torrent_private, load_torrent_b64_from_resolved, looks_like_private_magnet,
    normalize_infohash_hex, parse_magnet_url, parse_torrent_bytes, save_torrent_bytes_to_disk,
    scrape_torrent_trackers, translate_logical_file_indices, validate_magnet_uri,
};
pub use debrid::{
    DebridAccountStatus, get_provider_domains, get_provider_domains_with_local_address,
    invalidate_domain_cache, is_debrid_only_host, is_debrid_supported_host,
    is_debrid_supported_host_with_local_address, redact_debrid_secret, test_account,
    test_account_with_local_address, unrestrict_link, unrestrict_link_with_local_address,
};
pub use direct_code::resolve_file_host;
pub use torrent_native::{
    NATIVE_ENCRYPTION_UNSUPPORTED_ERR, NativeTorrentConfig, NativeTorrentManager, TorrentLiveStats,
};
#[cfg(unix)]
pub use torrent_rpc::RtorrentScgi;
pub use torrent_rpc::{
    Aria2Rpc, QBittorrentRpc, TorrentEngineKind, TorrentManager, TorrentSession,
    TorrentSessionManager, TransmissionRpc, detect_torrent_engines,
};

/// Maximum HTML bytes read by any filehoster/cloud resolver or deep page scraper (4 MiB).
pub const MAX_RESOLVER_HTML_BYTES: usize = 4 * 1024 * 1024;

/// 30 filehost domains whose free downloads require interactive CAPTCHAs / paywalls,
/// unlocked via an optional Debrid API key or in-app verification capture.
pub const DEBRID_ONLY_DOMAINS: &[&str] = &[
    "rapidgator.net",
    "rg.to",
    "nitroflare.com",
    "katfile.com",
    "katfile.biz",
    "katfile.cc",
    "katfile.cloud",
    "katfile.online",
    "turbobit.net",
    "ddownload.com",
    "ddl.to",
    "k2s.cc",
    "keep2share.cc",
    "hitfile.net",
    "fikper.com",
    "hexupload.net",
    "megaup.net",
    "uploadgig.com",
    "filefactory.com",
    "mexashare.com",
    "rapidrar.com",
    "alfafile.net",
    "clicknupload.click",
    "dailyuploads.net",
    "drop.download",
    "usersdrive.com",
    "douploads.net",
    "fileq.net",
    "filedot.to",
    "uploady.io",
];

/// 30 fast/uncapped free filehost & forge domains prioritized in LinkGrabber speed sorting.
pub const FAST_FREE_HOSTS: &[&str] = &[
    "gofile.io",
    "buzzheavier.com",
    "bzzhr.co",
    "fuckingfast.co",
    "mediafire.com",
    "krakenfiles.com",
    "workupload.com",
    "vikingfile.com",
    "pixeldrain.com",
    "swisstransfer.com",
    "qiwi.gg",
    "catbox.moe",
    "filebin.net",
    "dropbox.com",
    "drive.google.com",
    "drive.usercontent.google.com",
    "pcloud.link",
    "disk.yandex.com",
    "disk.yandex.ru",
    "mega.nz",
    "mega.co.nz",
    "github.com",
    "raw.githubusercontent.com",
    "gitlab.com",
    "codeberg.org",
    "huggingface.co",
    "archive.org",
    "sourceforge.net",
    "modrinth.com",
];

/// 21 known video/audio streaming platforms routed directly to `yt-dlp`.
pub const KNOWN_MEDIA_HOSTS: &[&str] = &[
    "youtube.com",
    "youtu.be",
    "youtube-nocookie.com",
    "twitch.tv",
    "vimeo.com",
    "tiktok.com",
    "soundcloud.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "dailymotion.com",
    "dai.ly",
    "kick.com",
    "rumble.com",
    "bilibili.com",
    "reddit.com",
    "v.redd.it",
    "facebook.com",
    "fb.watch",
    "streamable.com",
    "bandcamp.com",
];

/// 10 direct ephemeral file-drop hosts resolved directly via HTTP probe.
pub const DIRECT_EPHEMERAL_HOSTS: &[&str] = &[
    "catbox.moe",
    "files.catbox.moe",
    "litterbox.catbox.moe",
    "0x0.st",
    "transfer.sh",
    "uguu.se",
    "pomf2.lain.la",
    "qu.ax",
    "bashupload.com",
    "temp.sh",
];

/// Known dedicated filehost/cloud/code domains (excluding the 30 `DEBRID_ONLY_DOMAINS`).
const CORE_FILE_HOST_DOMAINS: &[&str] = &[
    "mediafire.com",
    "drive.google.com",
    "docs.google.com",
    "drive.usercontent.google.com",
    "gofile.io",
    "pixeldrain.com",
    "archive.org",
    "krakenfiles.com",
    "workupload.com",
    "fuckingfast.co",
    "1fichier.com",
    "filebin.net",
    "catbox.moe",
    "litterbox.catbox.moe",
    "0x0.st",
    "transfer.sh",
    "sourceforge.net",
    "dropbox.com",
    "github.com",
    "gitlab.com",
    "codeberg.org",
    "huggingface.co",
    "buzzheavier.com",
    "bzzhr.co",
    "bunkr.si",
    "bunkr.sk",
    "bunkr.cr",
    "bunkr.la",
    "bunkr.ph",
    "bunkr.black",
    "bunkr.red",
    "cyberdrop.me",
    "cyberdrop.cr",
    "onedrive.live.com",
    "1drv.ms",
    "mega.nz",
    "mega.co.nz",
    "disk.yandex.com",
    "disk.yandex.ru",
    "yadi.sk",
    "pcloud.link",
    "pcloud.com",
    "swisstransfer.com",
    "modrinth.com",
    "qiwi.gg",
    "spyderrock.com",
    "qiwi.lol",
    "vikingfile.com",
    "vik1ngf1le.online",
    "vikingf1le.us.to",
    "vikingfile.org",
    "send.cm",
    "send.now",
    "anondrop.net",
    "uguu.se",
    "pomf2.lain.la",
    "qu.ax",
    "bashupload.com",
    "temp.sh",
    "box.com",
    "cloud.mail.ru",
    "datanodes.to",
];

/// Domain alias groups allowed to share cookies across related CDN/mirror domains.
const COOKIE_ALIAS_GROUPS: &[&[&str]] = &[
    &["rg.to", "rapidgator.net"],
    &["ddl.to", "ddownload.com"],
    &["k2s.cc", "keep2share.cc"],
    &["send.cm", "send.now"],
    &["yadi.sk", "yandex.com", "yandex.ru"],
    &[
        "katfile.com",
        "katfile.cloud",
        "katfile.online",
        "katfile.biz",
        "katfile.cc",
    ],
    &[
        "vikingfile.com",
        "vik1ngf1le.online",
        "vik1ngf1le.site",
        "vikingf1le.us.to",
        "vikingfile.org",
    ],
    &["qiwi.gg", "spyderrock.com", "qiwi.lol"],
    &["buzzheavier.com", "bzzhr.co"],
    &["1drv.ms", "live.com", "sharepoint.com", "onedrive.com"],
    &["dropbox.com", "dropboxusercontent.com"],
    &["box.com", "boxcloud.com"],
];

/// Unified error type returned by resolvers and link analyzers.
#[derive(Debug, Error)]
pub enum ResolverError {
    /// A filehost reported an active free-tier cooldown or rate limit wait timer.
    #[error("{message}")]
    HostCooldownDetected {
        host_key: String,
        wait_seconds: u64,
        message: String,
        exact: bool,
    },

    /// A remote URL attempted to redirect or resolve to a loopback/internal address (SSRF guard).
    #[error("Blocked internal network target: {0}")]
    BlockedInternal(String),

    /// Always-Proxy fail-closed policy blocked an unproxied hop or protocol.
    #[error("Proxy required: {0}")]
    ProxyRequired(String),

    /// Catch-all resolver, parsing, or transport error.
    #[error("{0}")]
    Other(String),
}

impl ResolverError {
    pub fn cooldown(
        host_key: impl Into<String>,
        wait_seconds: u64,
        message: impl Into<String>,
        exact: bool,
    ) -> Self {
        let hk = host_key.into().trim().to_ascii_lowercase();
        let wait = wait_seconds.max(5);
        let raw_msg = message.into();
        let msg = if raw_msg.is_empty() {
            format!(
                "{} free download cooldown active (wait {})",
                if hk.is_empty() { "Host" } else { &hk },
                format_wait_duration(wait)
            )
        } else {
            raw_msg
        };
        Self::HostCooldownDetected {
            host_key: hk,
            wait_seconds: wait,
            message: msg,
            exact,
        }
    }
}

/// Optional callback invoked under Always-Proxy mode to check whether a destination URL requires a proxy.
pub type ProxyRequiredCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Execution context shared across all link analysis and host resolution operations.
#[derive(Clone)]
pub struct ResolverContext {
    pub settings: AppSettings,
    pub proxy_url: Option<String>,
    pub local_address: Option<String>,
    pub cookie_header: Option<String>,
    pub allow_direct_ftp: bool,
    pub allow_magnet_cache: bool,
    pub debrid_only: bool,
    pub raise_on_cooldown: bool,
    pub proxy_required_check: Option<ProxyRequiredCheck>,
}

impl fmt::Debug for ResolverContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolverContext")
            .field(
                "proxy_url",
                &self
                    .proxy_url
                    .as_deref()
                    .map(|p| redact_proxy_secrets(p, &[])),
            )
            .field("local_address", &self.local_address)
            .field(
                "has_cookie_header",
                &self.cookie_header.as_ref().is_some_and(|c| !c.is_empty()),
            )
            .field("allow_direct_ftp", &self.allow_direct_ftp)
            .field("allow_magnet_cache", &self.allow_magnet_cache)
            .field("debrid_only", &self.debrid_only)
            .field("raise_on_cooldown", &self.raise_on_cooldown)
            .field(
                "has_proxy_required_check",
                &self.proxy_required_check.is_some(),
            )
            .finish()
    }
}

impl Default for ResolverContext {
    fn default() -> Self {
        Self {
            settings: AppSettings::default(),
            proxy_url: None,
            local_address: None,
            cookie_header: None,
            allow_direct_ftp: true,
            allow_magnet_cache: true,
            debrid_only: false,
            raise_on_cooldown: false,
            proxy_required_check: None,
        }
    }
}

/// Validate and normalize an optional proxy URL for `target_url`, failing closed whenever a
/// non-empty configured proxy URL is invalid (refusing silent direct fallback).
///
/// Loopback `target_url`s bypass proxies and return `Ok(None)`.
pub fn resolve_validated_proxy(
    target_url: &str,
    proxy_url: Option<&str>,
) -> Result<Option<String>, ResolverError> {
    if !target_url.is_empty() && is_loopback_url(target_url) {
        return Ok(None);
    }
    let Some(trimmed) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    normalize_proxy_url(trimmed).map(Some).ok_or_else(|| {
        ResolverError::ProxyRequired(
            "Invalid proxy URL configured (refusing fail-open direct fallback)".into(),
        )
    })
}

impl ResolverContext {
    pub fn from_settings(settings: AppSettings) -> Self {
        Self {
            settings,
            ..Self::default()
        }
    }

    pub fn has_debrid(&self) -> bool {
        let p = self.settings.debrid_provider.trim().to_ascii_lowercase();
        !p.is_empty() && p != "none" && !self.settings.debrid_api_key.trim().is_empty()
    }

    pub fn debrid_proxy(&self) -> Option<&str> {
        if self.settings.proxy_bypass_debrid {
            None
        } else {
            self.proxy_url.as_deref()
        }
    }

    /// Return true when Always-Proxy policy forbids issuing direct Debrid API calls.
    pub fn debrid_blocked_by_proxy_policy(&self) -> bool {
        if self.settings.proxy_bypass_debrid {
            return false;
        }
        let api_url = crate::debrid::provider_api_base_url(&self.settings.debrid_provider);
        self.check_proxy_required(api_url)
    }

    pub fn checked_route_spec(&self) -> Result<RouteSpec, ResolverError> {
        let validated_proxy = resolve_validated_proxy("", self.proxy_url.as_deref())?;
        if let Some(norm) = validated_proxy {
            let parsed = Url::parse(&norm).ok();
            let port = parsed
                .as_ref()
                .and_then(|u| u.port_or_known_default())
                .unwrap_or(0);
            let raw_host = parsed.as_ref().and_then(|u| u.host_str());
            let host = raw_host
                .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
                .unwrap_or_default();
            let label = raw_host
                .map(|h| format!("{h}:{port}"))
                .unwrap_or_else(|| "Proxy".into());
            return Ok(RouteSpec {
                route_id: "proxy".into(),
                label,
                proxy_url: Some(norm.clone()),
                redacted_url: redact_proxy_secrets(&norm, &[]),
                is_direct: false,
                scheme: parsed
                    .as_ref()
                    .map(|u| u.scheme().to_string())
                    .unwrap_or_default(),
                host,
                port,
                username: parsed
                    .as_ref()
                    .map(|u| {
                        percent_decode_str(u.username())
                            .decode_utf8_lossy()
                            .into_owned()
                    })
                    .unwrap_or_default(),
                password: parsed
                    .as_ref()
                    .and_then(|u| u.password())
                    .map(|p| percent_decode_str(p).decode_utf8_lossy().into_owned())
                    .unwrap_or_default(),
                local_address: None,
            });
        }
        let mut r = RouteSpec::direct();
        r.local_address = self.local_address.clone();
        Ok(r)
    }

    pub fn check_proxy_required(&self, target_url: &str) -> bool {
        let has_valid_proxy = self
            .proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(normalize_proxy_url)
            .is_some();
        if has_valid_proxy {
            return false;
        }
        if let Some(ref cb) = self.proxy_required_check {
            return cb(target_url);
        }
        self.settings
            .proxy_mode
            .trim()
            .eq_ignore_ascii_case("always_proxy")
            && !aether_core::security::is_loopback_url(target_url)
    }
}

// ── Cooldown Timer Parsing ─────────────────────────────────────────────────────────────────

/// Format a cooldown duration in seconds cleanly (e.g. `1h 12m`, `45m`, `30s`).
pub fn format_wait_duration(wait_seconds: u64) -> String {
    let rem = wait_seconds.max(1);
    let hrs = rem / 3600;
    let rem = rem % 3600;
    let mins = rem / 60;
    let secs = rem % 60;
    let mut parts = Vec::new();
    if hrs > 0 {
        parts.push(format!("{hrs}h"));
    }
    if mins > 0 {
        parts.push(format!("{mins}m"));
    }
    if secs > 0 && hrs == 0 {
        parts.push(format!("{secs}s"));
    }
    if parts.is_empty() {
        format!("{wait_seconds}s")
    } else {
        parts.join(" ")
    }
}

/// Parse free-tier filehost wait timers (e.g. `"You must wait 45 minutes"`,
/// `"Wait 1 hour 12 minutes"`, `"Please wait 12:30 until your next download"`) into seconds.
///
/// Short `< 15s` countdowns are ignored unless `is_1fichier` is true or explicit cooldown
/// context (e.g. `"until your next download"`, `"bandwidth limit"`, `"cooldown"`) is present.
pub fn parse_host_cooldown_seconds(html_or_text: &str, is_1fichier: bool) -> Option<u64> {
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static STYLE_RE: OnceLock<Regex> = OnceLock::new();
    static BLOCK_TAG_RE: OnceLock<Regex> = OnceLock::new();
    static ANY_TAG_RE: OnceLock<Regex> = OnceLock::new();
    static WS_RE: OnceLock<Regex> = OnceLock::new();
    static NL_WS_RE: OnceLock<Regex> = OnceLock::new();
    static CUE_RE: OnceLock<Regex> = OnceLock::new();
    static UNIT_RE: OnceLock<Regex> = OnceLock::new();
    static STRONG_CTX_RE: OnceLock<Regex> = OnceLock::new();

    if html_or_text.is_empty() {
        return None;
    }

    let script_re =
        SCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<script\b[^>]*>.*?</script>").unwrap());
    let style_re = STYLE_RE.get_or_init(|| Regex::new(r"(?is)<style\b[^>]*>.*?</style>").unwrap());
    let block_re = BLOCK_TAG_RE.get_or_init(|| {
        Regex::new(r"(?i)</?(?:div|p|br|li|tr|td|th|h[1-6]|title|section|article|header|footer|table|form|blockquote|alert)\b[^>]*>").unwrap()
    });
    let any_tag_re = ANY_TAG_RE.get_or_init(|| Regex::new(r"<[^>]+>").unwrap());
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"[ \t\r\x0c\x0b]+").unwrap());
    let nl_ws_re = NL_WS_RE.get_or_init(|| Regex::new(r" *\n *").unwrap());

    let stripped = script_re.replace_all(html_or_text, " ");
    let stripped = style_re.replace_all(&stripped, " ");
    let stripped = block_re.replace_all(&stripped, "\n");
    let stripped = any_tag_re.replace_all(&stripped, " ");
    let unescaped = html_unescape(&stripped);
    let collapsed = ws_re.replace_all(&unescaped, " ");
    let cleaned = nl_ws_re.replace_all(&collapsed, "\n").trim().to_string();
    if cleaned.is_empty() {
        return None;
    }

    let strong_re = STRONG_CTX_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:until\s+(?:the\s+|your\s+)?next\s+download|between\s+(?:each\s+)?downloads?|you\s+(?:must|have\s+to)\s+wait|download[\s-]+limit|bandwidth[\s-]+limit|hourly\s+limit|daily\s+limit|cooldown)").unwrap()
    });
    let has_strong_ctx = is_1fichier || strong_re.is_match(&cleaned);

    let cue_re = CUE_RE.get_or_init(|| {
        Regex::new(
            r"(?ix)(?:
                you\s+(?:must|have\s+to|need\s+to)\s+wait(?:\s+(?:at\s+least|up\s+to|another|for|about))?
                |please\s+wait(?:\s+(?:at\s+least|up\s+to|another|for|about))?
                |(?:^|[\n.!?:;]\s*|\bwarning\s*!?\s*[^.\n]{0,90}?)\bwait(?:\s+(?:at\s+least|up\s+to|another|for|about))?
                |(?:next\s+download|download\s+again|another\s+download)(?:\s+will\s+be\s+available|\s+is\s+available|\s+available)?\s+in
                |(?:cooldown|wait\s+time|waiting\s+time)(?:\s+timer)?(?:\s+is)?(?:\s+active)?\s*[:\-–—]?\s*(?:wait\s+)?
            )\s*:?\s*
            (?P<dur>
                \b\d{1,2}:\d{2}(?::\d{2})?\b
                |\d+\s*(?:hours?|hrs?|hr|h|minutes?|mins?|min|m|seconds?|secs?|sec|s)\b
                    (?:[\s,]+(?:and\s+)?\d+\s*(?:hours?|hrs?|hr|h|minutes?|mins?|min|m|seconds?|secs?|sec|s)\b){0,2}
            )",
        )
        .unwrap()
    });
    let unit_re = UNIT_RE.get_or_init(|| {
        Regex::new(r"(?i)(\d+)\s*(hours?|hrs?|hr|h|minutes?|mins?|min|m|seconds?|secs?|sec|s)\b")
            .unwrap()
    });

    let mut best_secs: u64 = 0;
    for caps in cue_re.captures_iter(&cleaned) {
        let Some(dur_m) = caps.name("dur") else {
            continue;
        };
        let dur_raw = dur_m.as_str().trim();
        let mut total_s: u64 = 0;
        if dur_raw.contains(':') {
            let segs: Vec<u64> = dur_raw
                .split(':')
                .filter_map(|p| p.parse::<u64>().ok())
                .collect();
            if segs.len() == 3 {
                total_s = segs[0]
                    .saturating_mul(3600)
                    .saturating_add(segs[1].saturating_mul(60))
                    .saturating_add(segs[2]);
            } else if segs.len() == 2 {
                total_s = segs[0].saturating_mul(60).saturating_add(segs[1]);
            }
        } else {
            for uc in unit_re.captures_iter(dur_raw) {
                let val: u64 = uc.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
                let unit = uc
                    .get(2)
                    .map(|m| m.as_str().to_ascii_lowercase())
                    .unwrap_or_default();
                if unit.starts_with('h') {
                    total_s = total_s.saturating_add(val.saturating_mul(3600));
                } else if unit.starts_with('m') {
                    total_s = total_s.saturating_add(val.saturating_mul(60));
                } else {
                    total_s = total_s.saturating_add(val);
                }
            }
        }
        if (total_s >= 15 || (total_s > 0 && has_strong_ctx)) && total_s > best_secs {
            best_secs = total_s;
        }
    }
    if best_secs > 0 { Some(best_secs) } else { None }
}

pub(crate) fn has_strong_cooldown_context(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)(?:until\s+(?:the\s+|your\s+)?next\s+download|between\s+(?:each\s+)?downloads?|you\s+(?:must|have\s+to)\s+wait|download[\s-]+limit|bandwidth[\s-]+limit|hourly\s+limit|daily\s+limit|cooldown)").unwrap()
    });
    re.is_match(text)
}

pub(crate) fn check_html_cooldown(
    html_text: &str,
    host_key: &str,
    host_label: &str,
    raise_on_cooldown: bool,
) -> Result<Option<String>, ResolverError> {
    let is_1f = host_key.eq_ignore_ascii_case("1fichier");
    if let Some(wait_s) = parse_host_cooldown_seconds(html_text, is_1f) {
        let msg = format!(
            "{host_label} free download cooldown active (wait {}) — retry later or use another route.",
            format_wait_duration(wait_s)
        );
        if raise_on_cooldown {
            return Err(ResolverError::cooldown(host_key, wait_s, msg, true));
        }
        return Ok(Some(msg));
    }
    Ok(None)
}

// ── Host Classification & HTML/Cookie/SSRF Helpers ─────────────────────────────────────────

pub fn host_matches_domain(host: &str, domain: &str) -> bool {
    let h = normalize_host_dots(host);
    let d = normalize_host_dots(domain);
    !h.is_empty() && !d.is_empty() && (h == d || h.ends_with(&format!(".{d}")))
}

pub fn is_viking_mirror(host: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?i)(?:^|\.)vik[i1]ngf[i1]le\.").unwrap());
    re.is_match(host)
}

pub fn is_bunkr_or_cyberdrop(host: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re =
        RE.get_or_init(|| Regex::new(r"(?i)(?:^|\.)(?:bunkrr?|cyberdrop)\.[a-z]{2,}$").unwrap());
    re.is_match(host)
}

pub fn looks_like_nextcloud_url(parsed: &Url) -> bool {
    static PATH_RE: OnceLock<Regex> = OnceLock::new();
    static HOST_RE: OnceLock<Regex> = OnceLock::new();
    let path_re = PATH_RE.get_or_init(|| {
        Regex::new(r"^/(?:index\.php/)?s/[A-Za-z0-9]{8,}(?:/download)?/?$").unwrap()
    });
    let host_re = HOST_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[.-])(?:nextcloud|owncloud|cloud|drive|files|share|nc)(?:[.-]|$)")
            .unwrap()
    });
    let path = parsed.path();
    if !path_re.is_match(path) {
        return false;
    }
    let low_path = path.to_ascii_lowercase();
    if low_path.starts_with("/index.php/s/")
        || low_path.trim_end_matches('/').ends_with("/download")
    {
        return true;
    }
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    host_re.is_match(&host)
}

/// Return true when `url` belongs to a known dedicated file host, cloud share, code forge, or Nextcloud share.
pub fn is_file_host(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_low = normalize_host_dots(host);
    if CORE_FILE_HOST_DOMAINS
        .iter()
        .chain(DEBRID_ONLY_DOMAINS.iter())
        .any(|d| host_matches_domain(&host_low, d))
    {
        return true;
    }
    if is_viking_mirror(&host_low) || is_bunkr_or_cyberdrop(&host_low) {
        return true;
    }
    looks_like_nextcloud_url(&parsed)
}

/// Return true if a URL path ends with a direct downloadable file extension.
pub fn is_direct_extension(raw_url: &str) -> bool {
    const DIRECT_EXTS: &[&str] = &[
        ".zip",
        ".rar",
        ".7z",
        ".tar",
        ".gz",
        ".tgz",
        ".xz",
        ".txz",
        ".bz2",
        ".tbz2",
        ".zst",
        ".tzst",
        ".lz4",
        ".cab",
        ".iso",
        ".img",
        ".dmg",
        ".pkg",
        ".exe",
        ".msi",
        ".appimage",
        ".deb",
        ".rpm",
        ".apk",
        ".ipa",
        ".bin",
        ".run",
        ".jar",
        ".pdf",
        ".epub",
        ".mobi",
        ".azw3",
        ".djvu",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".odt",
        ".ods",
        ".odp",
        ".mp4",
        ".mkv",
        ".webm",
        ".avi",
        ".mov",
        ".flv",
        ".wmv",
        ".m4v",
        ".ts",
        ".m2ts",
        ".mpg",
        ".mpeg",
        ".mp3",
        ".flac",
        ".wav",
        ".ogg",
        ".opus",
        ".m4a",
        ".aac",
        ".wma",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".avif",
        ".bmp",
        ".tiff",
        ".tif",
        ".psd",
        ".torrent",
        ".csv",
        ".txt",
        ".001",
        ".r00",
        ".z01",
        ".part1.rar",
    ];
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let decoded = percent_decode_str(parsed.path())
        .decode_utf8_lossy()
        .to_ascii_lowercase();
    DIRECT_EXTS.iter().any(|ext| decoded.ends_with(ext))
}

/// Decode common HTML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`, `&nbsp;`, `&#NNN;`, `&#xHHH;`).
pub fn html_unescape(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(rel_semi) = raw[i..].find(';')
            && rel_semi <= 12
        {
            let entity = &raw[i + 1..i + rel_semi];
            let replacement = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = replacement {
                out.push(ch);
                i += rel_semi + 1;
                continue;
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Return true for a forbidden public -> loopback/internal SSRF transition.
pub fn is_remote_to_internal(src_url: &str, dst_url: &str) -> bool {
    !src_url.is_empty()
        && !dst_url.is_empty()
        && !is_internal_url(src_url)
        && is_internal_url(dst_url)
}

/// Return true when two URLs are same-site or belong to a known hoster CDN alias group.
pub fn same_site_for_cookies(url_a: &str, url_b: &str) -> bool {
    let (Ok(a), Ok(b)) = (Url::parse(url_a), Url::parse(url_b)) else {
        return false;
    };
    if a.scheme().eq_ignore_ascii_case("https") && !b.scheme().eq_ignore_ascii_case("https") {
        return false;
    }
    let (Some(ha), Some(hb)) = (a.host_str(), b.host_str()) else {
        return false;
    };
    let ha_n = normalize_host_dots(ha);
    let hb_n = normalize_host_dots(hb);
    if ha_n == hb_n {
        return true;
    }
    let ra = registrable_domain(&ha_n);
    let rb = registrable_domain(&hb_n);
    if ra.is_empty() || rb.is_empty() {
        return false;
    }
    if ra == rb {
        return true;
    }
    COOKIE_ALIAS_GROUPS
        .iter()
        .any(|grp| grp.contains(&ra.as_str()) && grp.contains(&rb.as_str()))
}

pub(crate) fn scoped_cookie_header(
    jar: &ManagedCookieJar,
    target_url: &str,
    origin_url: &str,
) -> String {
    let direct_ck = jar.cookie_header_for_url(target_url);
    if !direct_ck.is_empty() {
        return direct_ck;
    }
    if same_site_for_cookies(origin_url, target_url) {
        // Never leak `__Host-` prefix cookies across different hosts/paths during alias/sibling
        // fallback: RFC 6265bis requires `__Host-` cookies to be strictly host-only & Path=/.
        let fallback = jar.cookie_header_for_url(origin_url);
        let filtered: Vec<&str> = fallback
            .split(';')
            .map(str::trim)
            .filter(|pair| {
                if let Some((name, _)) = pair.split_once('=') {
                    let n = name.trim();
                    !n.is_empty()
                        && !n
                            .as_bytes()
                            .get(..7)
                            .is_some_and(|p| p.eq_ignore_ascii_case(b"__host-"))
                } else {
                    false
                }
            })
            .collect();
        return filtered.join("; ");
    }
    String::new()
}

/// Enforce RFC 9110 §10.1.3 Referer safety: remove `https://` Referer headers when targeting
/// a plaintext `http://` URL, and strip `#fragment` and `user:pass@` userinfo from any Referer.
pub(crate) fn strip_https_referer_on_http_target(
    headers: &mut HashMap<String, String>,
    target_url: &str,
) {
    let target_is_http = Url::parse(target_url.trim())
        .map(|u| u.scheme().eq_ignore_ascii_case("http"))
        .unwrap_or_else(|_| {
            target_url
                .trim()
                .to_ascii_lowercase()
                .starts_with("http://")
        });
    let ref_keys: Vec<String> = headers
        .keys()
        .filter(|k| k.eq_ignore_ascii_case("referer"))
        .cloned()
        .collect();
    for k in ref_keys {
        let Some(raw) = headers.get(&k).cloned() else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            headers.remove(&k);
            continue;
        }
        if let Ok(mut parsed) = Url::parse(trimmed) {
            if !matches!(parsed.scheme(), "http" | "https")
                || (target_is_http && parsed.scheme().eq_ignore_ascii_case("https"))
            {
                headers.remove(&k);
                continue;
            }
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_fragment(None);
            headers.insert(k, parsed.to_string());
        } else if target_is_http && trimmed.to_ascii_lowercase().starts_with("https://") {
            headers.remove(&k);
        }
    }
}

pub(crate) fn finalize_probed_headers(
    jar: &ManagedCookieJar,
    mut extra: HashMap<String, String>,
    direct_url: &str,
    resolved_url: &str,
    probed_cookie_header: &str,
) -> HashMap<String, String> {
    let eff_target = if resolved_url.is_empty() {
        direct_url
    } else {
        resolved_url
    };
    strip_https_referer_on_http_target(&mut extra, eff_target);
    let probed_ck = probed_cookie_header.trim();
    if !probed_ck.is_empty() {
        extra.insert("Cookie".into(), probed_ck.to_string());
        return extra;
    }
    if extra.is_empty() || resolved_url.is_empty() {
        return extra;
    }
    let downgraded = Url::parse(direct_url)
        .map(|u| u.scheme().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
        && Url::parse(resolved_url)
            .map(|u| !u.scheme().eq_ignore_ascii_case("https"))
            .unwrap_or(false);
    if !downgraded && same_site_for_cookies(direct_url, resolved_url) {
        return extra;
    }
    let ck = jar.cookie_header_for_url(resolved_url);
    if !ck.is_empty() {
        extra.insert("Cookie".into(), ck);
    } else {
        extra.retain(|k, _| !k.eq_ignore_ascii_case("cookie"));
    }
    extra
}

pub(crate) fn browser_headers(referer: &str) -> HashMap<String, String> {
    let mut h = HashMap::new();
    h.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
    h.insert(
        "Accept".into(),
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".into(),
    );
    h.insert("Accept-Language".into(), "en-US,en;q=0.9".into());
    if !referer.is_empty() {
        h.insert("Referer".into(), referer.into());
    }
    h
}

pub(crate) const ALWAYS_PROXY_BLOCK_MSG: &str =
    "Always-Proxy mode blocked this request because no proxy route is active.";

pub(crate) type ProxyHopGuard = Box<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

pub(crate) fn make_proxy_hop_guard(
    ctx: &ResolverContext,
    initial_url: &str,
) -> Option<ProxyHopGuard> {
    make_proxy_hop_guard_for(ctx, initial_url, initial_url)
}

pub(crate) fn make_proxy_hop_guard_for(
    ctx: &ResolverContext,
    origin_url: &str,
    target_url: &str,
) -> Option<ProxyHopGuard> {
    let client_has_proxy = !is_loopback_url(origin_url)
        && !is_loopback_url(target_url)
        && ctx
            .proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(normalize_proxy_url)
            .is_some();
    if client_has_proxy {
        return None;
    }
    if let Some(check) = ctx.proxy_required_check.as_ref().cloned() {
        return Some(Box::new(move |hop_url: &str| {
            if check(hop_url) {
                Err(ALWAYS_PROXY_BLOCK_MSG.to_string())
            } else {
                Ok(())
            }
        }));
    }
    if ctx
        .settings
        .proxy_mode
        .trim()
        .eq_ignore_ascii_case("always_proxy")
    {
        return Some(Box::new(move |hop_url: &str| {
            if !is_loopback_url(hop_url) {
                Err(ALWAYS_PROXY_BLOCK_MSG.to_string())
            } else {
                Ok(())
            }
        }));
    }
    None
}

pub(crate) fn check_proxy_hop(
    ctx: &ResolverContext,
    origin_url: &str,
    target_url: &str,
) -> Result<(), ResolverError> {
    if ctx.check_proxy_required(target_url) {
        return Err(ResolverError::ProxyRequired(ALWAYS_PROXY_BLOCK_MSG.into()));
    }
    if let Some(guard) = make_proxy_hop_guard_for(ctx, origin_url, target_url) {
        guard(target_url).map_err(ResolverError::ProxyRequired)?;
    }
    Ok(())
}

pub(crate) fn build_resolver_client(
    target_url: &str,
    ctx: &ResolverContext,
    timeout_secs: u64,
) -> Result<wreq::Client, ResolverError> {
    let validated_proxy = resolve_validated_proxy(target_url, ctx.proxy_url.as_deref())?;
    if ctx.check_proxy_required(target_url) {
        return Err(ResolverError::ProxyRequired(ALWAYS_PROXY_BLOCK_MSG.into()));
    }
    let mut cfg = HttpClientConfig::for_target(
        target_url,
        validated_proxy.as_deref(),
        ctx.local_address.as_deref(),
    );
    cfg.connect_timeout = Duration::from_secs(timeout_secs.min(8));
    cfg.read_timeout = Some(Duration::from_secs(timeout_secs));
    cfg.identity_encoding = false; // Allow gzip/br for HTML/JSON API responses
    cfg.chrome_tls = true;
    build_http_client(&cfg).map_err(map_net_err)
}

pub(crate) fn build_initial_jar(ctx: &ResolverContext, origin_url: &str) -> ManagedCookieJar {
    let mut jar = ManagedCookieJar::new();
    if let Some(ref ck) = ctx.cookie_header
        && !ck.trim().is_empty()
    {
        jar.absorb_cookie_header(ck, origin_url);
    }
    jar
}

pub(crate) fn map_net_err(err: NetError) -> ResolverError {
    match err {
        NetError::ProxyRequired(msg) => ResolverError::ProxyRequired(msg),
        NetError::PermanentHttp {
            status: 403,
            message,
        } if message.starts_with("Blocked ")
            || message.contains("SSRF blocked:")
            || message.contains("Blocked redirect")
            || message.contains("Blocked DNS")
            || message.contains("internal") =>
        {
            ResolverError::BlockedInternal(message)
        }
        NetError::QuotaCooldown {
            wait_seconds,
            exact,
            reason,
        } => ResolverError::cooldown("", wait_seconds.ceil().max(5.0) as u64, reason, exact),
        NetError::MegaQuotaExceeded {
            wait_seconds,
            exact,
        } => ResolverError::cooldown(
            "mega",
            wait_seconds.ceil().max(5.0) as u64,
            format!(
                "MEGA bandwidth quota exceeded (resets in {})",
                format_wait_duration(wait_seconds.ceil().max(5.0) as u64)
            ),
            exact,
        ),
        other => ResolverError::Other(other.to_string()),
    }
}

pub(crate) fn redact_err_for_ctx(msg: &str, ctx: &ResolverContext) -> String {
    let mut secrets = Vec::new();
    if let Some(ref pu) = ctx.proxy_url
        && let Ok(parsed) = Url::parse(pu)
        && let Some(pw) = parsed.password()
    {
        secrets.push(pw.to_string());
    }
    if !ctx.settings.debrid_api_key.is_empty() {
        secrets.push(ctx.settings.debrid_api_key.clone());
    }
    redact_proxy_secrets(msg, &secrets)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_direct_item(
    url: &str,
    resolved_url: &str,
    filename: &str,
    package_name: &str,
    size_bytes: u64,
    supports_range: bool,
    content_type: &str,
    extra_headers: HashMap<String, String>,
    host_key: &str,
) -> GrabbedItem {
    let clean_name = sanitize_filename(filename);
    let mut item = GrabbedItem::ready(url.to_string(), clean_name.clone());
    item.resolved_url = resolved_url.to_string();
    item.package_name = package_name.to_string();
    item.size_bytes = size_bytes;
    item.engine = "http".into();
    item.category = infer_category(&clean_name, content_type);
    item.formats = vec!["best".into()];
    item.selected_format = "best".into();
    item.supports_range = supports_range;
    item.extra_headers = extra_headers;
    item.host_key = if host_key.is_empty() {
        host_key_from_url(url)
    } else {
        host_key.to_string()
    };
    item
}

pub(crate) fn make_error_item(
    url: &str,
    package_name: &str,
    message: &str,
    can_open_browser: Option<bool>,
) -> GrabbedItem {
    let can_open = can_open_browser.unwrap_or_else(|| {
        let low = message.to_ascii_lowercase();
        [
            "captcha",
            "turnstile",
            "cloudflare",
            "challenge",
            "cooldown",
            "browser",
            "wait",
            "anti-bot",
            "premium",
            "debrid",
            "403",
            "gated",
        ]
        .iter()
        .any(|kw| low.contains(kw))
    });
    let mut item = GrabbedItem::error(url.to_string(), message.to_string(), can_open);
    item.filename = filename_from_url(url, "");
    item.package_name = package_name.to_string();
    item.resolved_url = url.to_string();
    item.host_key = host_key_from_url(url);
    item
}

/// Replace any resolver output steering a remote origin at a loopback/internal address with an error item.
pub(crate) fn guard_resolved_items(origin_url: &str, items: Vec<GrabbedItem>) -> Vec<GrabbedItem> {
    if origin_url.is_empty() || is_internal_url(origin_url) {
        return items;
    }
    items
        .into_iter()
        .map(|it| {
            if it.status != "error"
                && (is_remote_to_internal(origin_url, &it.resolved_url)
                    || is_remote_to_internal(origin_url, &it.url))
            {
                make_error_item(
                    origin_url,
                    if it.package_name.is_empty() {
                        "File Host"
                    } else {
                        &it.package_name
                    },
                    "Blocked: the remote link resolved to a local (loopback) or internal network address.",
                    Some(false),
                )
            } else {
                it
            }
        })
        .collect()
}

pub(crate) fn is_attachment_disposition(cdisp: &str) -> bool {
    cdisp
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("attachment")
}

pub(crate) fn extract_direct_meta(
    resp: &wreq::Response,
    final_url: &str,
) -> (bool, bool, String, String, u64, bool) {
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
    let status = resp.status().as_u16();
    let mut clen = parse_content_range(content_range)
        .and_then(|(_, _, tot)| tot)
        .unwrap_or(0);
    if clen == 0 && status != 206 && content_range.is_empty() {
        clen = hdrs
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
    }
    let supports_range = status < 400
        && (accept_ranges.contains("bytes") || (status == 206 && !content_range.is_empty()));
    let is_attachment = is_attachment_disposition(cdisp);
    let is_html = ctype == "text/html" || ctype == "application/xhtml+xml";
    let filename =
        parse_content_disposition(cdisp).unwrap_or_else(|| filename_from_url(final_url, &ctype));
    (
        is_html,
        is_attachment,
        ctype,
        filename,
        clen,
        supports_range,
    )
}

pub(crate) async fn try_read_bounded_bytes(
    resp: wreq::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ResolverError> {
    let mut out = Vec::with_capacity(max_bytes.min(16384));
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| ResolverError::Other(format!("HTTP response body stream error: {e}")))?;
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = remaining.min(chunk.len());
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= max_bytes {
            break;
        }
    }
    Ok(out)
}

pub(crate) async fn try_read_bounded_text(
    resp: wreq::Response,
    max_bytes: usize,
) -> Result<String, ResolverError> {
    let raw = try_read_bounded_bytes(resp, max_bytes).await?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

pub(crate) fn encode_form_urlencoded(form_fields: &[(String, String)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form_fields.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish()
}

pub(crate) struct HtmlOrDirect {
    pub direct_item: Option<GrabbedItem>,
    pub status_code: u16,
    pub final_url: String,
    pub html: String,
}

/// Stream-inspect a URL: immediately return a ready `GrabbedItem` if the server returned a
/// binary/attachment payload (never buffering multi-GB files), otherwise read up to 4 MiB HTML.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_html_or_direct(
    client: &wreq::Client,
    origin_url: &str,
    target_url: &str,
    pkg_label: &str,
    headers: &HashMap<String, String>,
    ctx: &ResolverContext,
    jar: &mut ManagedCookieJar,
    max_html_bytes: usize,
) -> Result<HtmlOrDirect, ResolverError> {
    if is_remote_to_internal(origin_url, target_url) {
        return Err(ResolverError::BlockedInternal(
            "Blocked resolver URL pointing a remote link at an internal address".into(),
        ));
    }
    check_proxy_hop(ctx, origin_url, target_url)?;
    let hop_guard = make_proxy_hop_guard_for(ctx, origin_url, target_url);
    let rr = send_with_redirects_guarded(
        client,
        Method::GET,
        target_url,
        headers,
        false,
        ctx.proxy_url.as_deref(),
        Some(jar.clone()),
        hop_guard.as_deref(),
    )
    .await
    .map_err(map_net_err)?;

    if is_remote_to_internal(origin_url, &rr.final_url) {
        return Err(ResolverError::BlockedInternal(
            "Blocked redirect from a remote URL to an internal address".into(),
        ));
    }
    check_proxy_hop(ctx, origin_url, &rr.final_url)?;
    if !rr.resolved_cookie_header.is_empty() {
        jar.absorb_cookie_header(&rr.resolved_cookie_header, &rr.final_url);
    }

    let status_code = rr.response.status().as_u16();
    let (is_html, is_attachment, ctype, filename, clen, supports_range) =
        extract_direct_meta(&rr.response, &rr.final_url);
    if !is_html
        && status_code < 400
        && (is_attachment || (!ctype.is_empty() && !ctype.starts_with("text/")))
    {
        let mut extra_out = HashMap::new();
        for (hk, hv) in headers {
            if hk.eq_ignore_ascii_case("referer") && !hv.is_empty() {
                extra_out.insert("Referer".into(), hv.clone());
            }
        }
        strip_https_referer_on_http_target(&mut extra_out, &rr.final_url);
        let ck = if !rr.resolved_cookie_header.is_empty() {
            rr.resolved_cookie_header.clone()
        } else {
            scoped_cookie_header(jar, &rr.final_url, target_url)
        };
        if !ck.is_empty() {
            extra_out.insert("Cookie".into(), ck);
        }
        let item = make_direct_item(
            origin_url,
            &rr.final_url,
            &filename,
            pkg_label,
            clen,
            supports_range,
            &ctype,
            extra_out,
            "",
        );
        return Ok(HtmlOrDirect {
            direct_item: Some(item),
            status_code,
            final_url: rr.final_url,
            html: String::new(),
        });
    }

    let html = try_read_bounded_text(rr.response, max_html_bytes).await?;
    Ok(HtmlOrDirect {
        direct_item: None,
        status_code,
        final_url: rr.final_url,
        html,
    })
}

async fn verify_dns_not_internal(url: &Url) -> Result<(), ResolverError> {
    let Some(host) = url.host_str() else {
        return Err(ResolverError::BlockedInternal(
            "URL missing hostname".into(),
        ));
    };
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let port = url.port_or_known_default().unwrap_or(80);
    if let Ok(addrs) = tokio::net::lookup_host((host, port)).await {
        for addr in addrs {
            if is_internal_ip(addr.ip()) {
                return Err(ResolverError::BlockedInternal(format!(
                    "Blocked DNS resolution from remote host {host} to internal IP {}",
                    addr.ip()
                )));
            }
        }
    }
    Ok(())
}

/// Perform a single non-redirecting GET with SSRF guard + cookie jar propagation.
pub(crate) async fn send_get_single(
    client: &wreq::Client,
    origin_url: &str,
    target_url: &str,
    headers: &HashMap<String, String>,
    ctx: &ResolverContext,
    jar: &mut ManagedCookieJar,
) -> Result<wreq::Response, ResolverError> {
    let parsed =
        validate_http_redirect(origin_url, target_url).map_err(ResolverError::BlockedInternal)?;
    check_proxy_hop(ctx, origin_url, target_url)?;
    let has_valid_proxy = ctx
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(normalize_proxy_url)
        .is_some();
    if !is_internal_url(origin_url) && !has_valid_proxy {
        verify_dns_not_internal(&parsed).await?;
    }
    let hdr_map = prepare_request_headers(&Method::GET, target_url, headers, false, jar);
    let resp = client
        .get(target_url)
        .headers(hdr_map)
        .send()
        .await
        .map_err(|e| map_net_err(map_wreq_error(e, ctx.proxy_url.as_deref())))?;
    for sc in resp.headers().get_all(http::header::SET_COOKIE) {
        if let Ok(s) = sc.to_str() {
            jar.absorb_set_cookie(s, target_url);
        }
    }
    Ok(resp)
}

/// Perform an SSRF-validated form POST with cookie jar propagation and optional redirect following.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_post_form(
    client: &wreq::Client,
    origin_url: &str,
    target_url: &str,
    form_fields: &[(String, String)],
    headers: &HashMap<String, String>,
    follow_redirects: bool,
    ctx: &ResolverContext,
    jar: &mut ManagedCookieJar,
) -> Result<(wreq::Response, String), ResolverError> {
    let parsed =
        validate_http_redirect(origin_url, target_url).map_err(ResolverError::BlockedInternal)?;
    check_proxy_hop(ctx, origin_url, target_url)?;
    let has_valid_proxy = ctx
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(normalize_proxy_url)
        .is_some();
    if !is_internal_url(origin_url) && !has_valid_proxy {
        verify_dns_not_internal(&parsed).await?;
    }
    let encoded_body = encode_form_urlencoded(form_fields);

    let mut hdr_map = prepare_request_headers(&Method::POST, target_url, headers, false, jar);
    hdr_map.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );

    let resp = client
        .post(target_url)
        .headers(hdr_map)
        .body(encoded_body)
        .send()
        .await
        .map_err(|e| map_net_err(map_wreq_error(e, ctx.proxy_url.as_deref())))?;

    for sc in resp.headers().get_all(http::header::SET_COOKIE) {
        if let Ok(s) = sc.to_str() {
            jar.absorb_set_cookie(s, target_url);
        }
    }

    if follow_redirects {
        let status = resp.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) && let Some(loc) = resp
            .headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
        {
            let next_url = parsed
                .join(loc.trim())
                .map_err(|e| ResolverError::Other(format!("Invalid redirect URL: {e}")))?
                .to_string();
            validate_http_redirect(origin_url, &next_url)
                .map_err(ResolverError::BlockedInternal)?;
            check_proxy_hop(ctx, origin_url, &next_url)?;
            let mut next_hdrs = headers.clone();
            if !can_forward_cookies(target_url, &next_url) {
                next_hdrs.retain(|k, _| !k.eq_ignore_ascii_case("cookie"));
            }
            strip_https_referer_on_http_target(&mut next_hdrs, &next_url);
            let hop_guard = make_proxy_hop_guard_for(ctx, origin_url, target_url);
            let rr = send_with_redirects_guarded(
                client,
                Method::GET,
                &next_url,
                &next_hdrs,
                false,
                ctx.proxy_url.as_deref(),
                Some(jar.clone()),
                hop_guard.as_deref(),
            )
            .await
            .map_err(map_net_err)?;
            check_proxy_hop(ctx, origin_url, &rr.final_url)?;
            if !rr.resolved_cookie_header.is_empty() {
                jar.absorb_cookie_header(&rr.resolved_cookie_header, &rr.final_url);
            }
            return Ok((rr.response, rr.final_url));
        }
    }

    Ok((resp, target_url.to_string()))
}

/// Probe a direct candidate URL with SSRF guard relative to `origin_url`.
pub(crate) async fn probe_resolved_direct(
    client: &wreq::Client,
    origin_url: &str,
    direct_url: &str,
    extra_headers: &HashMap<String, String>,
    ctx: &ResolverContext,
) -> Result<ProbeResult, ResolverError> {
    if is_remote_to_internal(origin_url, direct_url) {
        return Err(ResolverError::BlockedInternal(
            "Blocked resolver URL pointing a remote link at an internal address".into(),
        ));
    }
    check_proxy_hop(ctx, origin_url, direct_url)?;
    let hop_guard = make_proxy_hop_guard_for(ctx, origin_url, direct_url);
    let res = probe_http_with_client_guarded(
        client,
        direct_url,
        extra_headers,
        ctx.proxy_url.as_deref(),
        true,
        hop_guard.as_deref(),
    )
    .await
    .map_err(map_net_err)?;
    if is_remote_to_internal(origin_url, &res.final_url) {
        return Err(ResolverError::BlockedInternal(
            "Blocked redirect from a remote URL to an internal address".into(),
        ));
    }
    check_proxy_hop(ctx, origin_url, &res.final_url)?;
    Ok(res)
}

/// Resolve a URL directly via HTTP probe (returning `Ok(Some(item))` if non-HTML and status < 400).
pub(crate) async fn resolve_generic_direct(
    direct_url: &str,
    pkg_label: &str,
    origin_url: &str,
    extra_headers: &HashMap<String, String>,
    ctx: &ResolverContext,
) -> Result<Option<GrabbedItem>, ResolverError> {
    let eff_origin = if origin_url.is_empty() {
        direct_url
    } else {
        origin_url
    };
    let client = build_resolver_client(direct_url, ctx, 12)?;
    let mut hdrs = extra_headers.clone();
    // Never downgrade an `https://` Referer onto a plaintext `http://` target URL!
    if direct_url
        .trim()
        .to_ascii_lowercase()
        .starts_with("http://")
    {
        hdrs.retain(|k, v| {
            !(k.eq_ignore_ascii_case("referer")
                && v.trim().to_ascii_lowercase().starts_with("https://"))
        });
    }
    if (eff_origin == direct_url || same_site_for_cookies(eff_origin, direct_url))
        && let Some(ref ck) = ctx.cookie_header
        && !ck.trim().is_empty()
        && !hdrs.keys().any(|k| k.eq_ignore_ascii_case("cookie"))
    {
        hdrs.insert("Cookie".into(), ck.clone());
    }
    let info = probe_resolved_direct(&client, eff_origin, direct_url, &hdrs, ctx).await?;
    if !info.is_html && info.status_code < 400 {
        let mut out_hdrs = extra_headers.clone();
        out_hdrs.retain(|k, _| !k.eq_ignore_ascii_case("cookie"));
        if info
            .final_url
            .trim()
            .to_ascii_lowercase()
            .starts_with("http://")
        {
            out_hdrs.retain(|k, v| {
                !(k.eq_ignore_ascii_case("referer")
                    && v.trim().to_ascii_lowercase().starts_with("https://"))
            });
        }
        if !info.resolved_cookie_header.is_empty() {
            out_hdrs.insert("Cookie".into(), info.resolved_cookie_header);
        }
        return Ok(Some(make_direct_item(
            eff_origin,
            &info.final_url,
            &info.filename,
            pkg_label,
            info.content_length,
            info.supports_range,
            &info.content_type,
            out_hdrs,
            "",
        )));
    }
    Ok(None)
}

/// Resolve a relative URL against a base URL cleanly.
pub(crate) fn resolve_relative_url(base: &str, href: &str) -> Option<String> {
    let trimmed = href.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("//") {
        let scheme = Url::parse(base)
            .ok()
            .map(|u| u.scheme().to_string())
            .unwrap_or_else(|| "https".into());
        return Some(format!("{scheme}:{trimmed}"));
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Some(trimmed.to_string());
    }
    Url::parse(base)
        .ok()
        .and_then(|u| u.join(trimmed).ok())
        .map(|u| u.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_list_counts_match_specification() {
        assert_eq!(DEBRID_ONLY_DOMAINS.len(), 30);
        // 1fichier.com is strictly cooldown-gated (HOST_COOLDOWN_DEFAULTS), not a fast-free host.
        assert_eq!(FAST_FREE_HOSTS.len(), 29);
        assert!(!FAST_FREE_HOSTS.contains(&"1fichier.com"));
        assert_eq!(KNOWN_MEDIA_HOSTS.len(), 21);
        assert_eq!(DIRECT_EPHEMERAL_HOSTS.len(), 10);
    }

    #[test]
    fn parse_host_cooldown_seconds_handles_all_formats() {
        assert_eq!(
            parse_host_cooldown_seconds("You must wait 45 minutes", true),
            Some(2700)
        );
        assert_eq!(
            parse_host_cooldown_seconds(
                "<div class='err'>Wait <b>1</b> hour <span>12</span> minutes</div>",
                false
            ),
            Some(4320)
        );
        assert_eq!(
            parse_host_cooldown_seconds("Please wait 12:30 until your next download.", false),
            Some(750)
        );
        assert_eq!(
            parse_host_cooldown_seconds("Cooldown timer: 01:02:03", false),
            Some(3723)
        );
        // Short 5s JS button countdown ignored without strong cooldown context
        assert_eq!(
            parse_host_cooldown_seconds("<span>Please wait 5 seconds</span>", false),
            None
        );
        // On 1Fichier even short waits count as cooldowns
        assert_eq!(
            parse_host_cooldown_seconds("<span>Please wait 8 seconds</span>", true),
            Some(8)
        );
        // Script tags must be stripped
        assert_eq!(
            parse_host_cooldown_seconds(
                "<script>var msg = 'Please wait 30 minutes';</script><p>Ready</p>",
                false
            ),
            None
        );
    }

    #[test]
    fn map_net_err_propagates_blocked_internal_for_schemes_and_ssrf_dns() {
        for msg in [
            "Blocked unsupported redirect scheme: file",
            "Blocked unsupported redirect scheme: javascript",
            "Blocked URL without hostname",
            "SSRF blocked: loopback host localhost resolved to non-loopback IP 1.2.3.4",
            "dns error: SSRF blocked: remote host evil.test resolved to internal IP 127.0.0.1",
            "Blocked redirect from remote origin to internal address (127.0.0.1)",
            "Blocked DNS resolution from remote host rebind.test to internal IP 10.0.0.1",
        ] {
            let mapped = map_net_err(NetError::permanent_http(403, msg));
            assert!(
                matches!(mapped, ResolverError::BlockedInternal(_)),
                "expected BlockedInternal for {msg:?}, got {mapped:?}"
            );
        }

        // Ordinary HTTP 403 must stay ResolverError::Other
        let normal_403 = map_net_err(NetError::permanent_http(403, "HTTP 403 Forbidden"));
        assert!(matches!(normal_403, ResolverError::Other(_)));
    }

    #[tokio::test]
    async fn resolve_generic_direct_withholds_cookies_when_origin_is_cross_site() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_cookies = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let sc_srv = seen_cookies.clone();

        tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                for line in req.lines() {
                    if line.to_ascii_lowercase().starts_with("cookie:") {
                        sc_srv.lock().push(line.to_string());
                    }
                }
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\nDATA";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let ctx = ResolverContext {
            cookie_header: Some("auth=SECRET_TOKEN".into()),
            ..Default::default()
        };

        // Cross-site origin (localhost -> 127.0.0.1): cookie MUST NOT be attached
        let direct_url = format!("http://127.0.0.1:{port}/file.bin");
        let cross_origin = format!("http://localhost:{port}/page");
        let item =
            resolve_generic_direct(&direct_url, "Test", &cross_origin, &HashMap::new(), &ctx)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(item.status, "ready");
        assert!(
            seen_cookies.lock().is_empty(),
            "cross-site resolve_generic_direct must not leak cookies; saw {:?}",
            *seen_cookies.lock()
        );

        // Same-site origin: cookie IS attached
        let same_origin = format!("http://127.0.0.1:{port}/page");
        let item2 =
            resolve_generic_direct(&direct_url, "Test", &same_origin, &HashMap::new(), &ctx)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(item2.status, "ready");
        assert!(
            seen_cookies
                .lock()
                .iter()
                .any(|c| c.contains("auth=SECRET_TOKEN")),
            "same-site resolve_generic_direct must forward cookie"
        );
    }

    #[test]
    fn resolve_validated_proxy_and_build_resolver_client_fail_closed_on_invalid_proxy() {
        let remote_url = "https://example.com/file.zip";
        let loopback_url = "http://127.0.0.1:8080/file.zip";

        for bad_proxy in [
            "://bad-proxy",
            "ftp://proxy.example:21",
            "http://proxy.example:99999",
            "http://proxy.example:0",
            "socks5h://bad host:1080",
            "invalid://proxy",
        ] {
            let err = resolve_validated_proxy(remote_url, Some(bad_proxy)).unwrap_err();
            assert!(
                matches!(err, ResolverError::ProxyRequired(_)),
                "expected ProxyRequired for {bad_proxy:?}, got {err:?}"
            );

            // Loopback targets bypass proxy even when proxy_url is invalid
            assert_eq!(
                resolve_validated_proxy(loopback_url, Some(bad_proxy)).unwrap(),
                None
            );

            // build_resolver_client MUST fail closed on remote targets
            let ctx = ResolverContext {
                proxy_url: Some(bad_proxy.into()),
                ..Default::default()
            };
            let Err(cli_err) = build_resolver_client(remote_url, &ctx, 10) else {
                panic!("build_resolver_client must fail closed for {bad_proxy:?}");
            };
            assert!(
                matches!(cli_err, ResolverError::ProxyRequired(_)),
                "build_resolver_client must fail closed for {bad_proxy:?}, got {cli_err:?}"
            );
            assert!(
                build_resolver_client(loopback_url, &ctx, 10).is_ok(),
                "loopback build_resolver_client should bypass invalid proxy"
            );
        }

        // None and whitespace-only proxy_url return Ok(None) and build direct client
        for empty in [None, Some(""), Some("   \t ")] {
            assert_eq!(resolve_validated_proxy(remote_url, empty).unwrap(), None);
            let ctx = ResolverContext {
                proxy_url: empty.map(str::to_string),
                ..Default::default()
            };
            assert!(build_resolver_client(remote_url, &ctx, 10).is_ok());
        }

        // Valid proxy normalizes cleanly and builds client
        assert_eq!(
            resolve_validated_proxy(remote_url, Some("  socks5h://127.0.0.1:1080  ")).unwrap(),
            Some("socks5h://127.0.0.1:1080".to_string())
        );
        let valid_ctx = ResolverContext {
            proxy_url: Some("socks5h://127.0.0.1:1080".into()),
            ..Default::default()
        };
        assert!(build_resolver_client(remote_url, &valid_ctx, 10).is_ok());
    }

    #[test]
    fn checked_route_spec_and_check_proxy_required_fail_closed_on_invalid_or_blank_proxy() {
        let always_proxy_cb: ProxyRequiredCheck = Arc::new(|_| true);

        // None, empty, whitespace-only, and invalid proxy URLs MUST NEVER bypass check_proxy_required
        for non_valid in [
            None,
            Some(""),
            Some("   \t\n "),
            Some("invalid://proxy"),
            Some("ftp://proxy.example:21"),
            Some("http://proxy.example:0"),
        ] {
            let ctx = ResolverContext {
                proxy_url: non_valid.map(str::to_string),
                proxy_required_check: Some(Arc::clone(&always_proxy_cb)),
                ..Default::default()
            };
            assert!(
                ctx.check_proxy_required("https://example.com/file.bin"),
                "check_proxy_required must stay true for non-valid proxy {non_valid:?}"
            );
        }

        // Valid proxy URL satisfies check_proxy_required
        let valid_ctx = ResolverContext {
            proxy_url: Some("  http://127.0.0.1:8080  ".into()),
            proxy_required_check: Some(Arc::clone(&always_proxy_cb)),
            ..Default::default()
        };
        assert!(!valid_ctx.check_proxy_required("https://example.com/file.bin"));

        // checked_route_spec fails closed on invalid non-empty proxy URLs
        for bad_proxy in [
            "invalid://proxy",
            "ftp://proxy.example:21",
            "http://proxy.example:0",
            "://bad",
        ] {
            let ctx = ResolverContext {
                proxy_url: Some(bad_proxy.into()),
                ..Default::default()
            };
            let err = ctx.checked_route_spec().unwrap_err();
            assert!(
                matches!(err, ResolverError::ProxyRequired(_)),
                "checked_route_spec must fail closed for {bad_proxy:?}, got {err:?}"
            );
        }

        // None / whitespace-only returns direct route, valid proxy returns proxy route
        for empty in [None, Some(""), Some("   ")] {
            let ctx = ResolverContext {
                proxy_url: empty.map(str::to_string),
                ..Default::default()
            };
            let r = ctx.checked_route_spec().unwrap();
            assert!(r.is_direct);
            assert!(r.proxy_url.is_none());
        }
        let proxy_route = valid_ctx.checked_route_spec().unwrap();
        assert!(!proxy_route.is_direct);
        assert_eq!(
            proxy_route.proxy_url.as_deref(),
            Some("http://127.0.0.1:8080/")
        );
    }

    #[test]
    fn checked_route_spec_percent_decodes_credentials_while_preserving_encoded_proxy_url() {
        let ctx = ResolverContext {
            proxy_url: Some("http://u%3A1:p%40ss%232@proxy.example:8080".into()),
            ..Default::default()
        };
        let route = ctx.checked_route_spec().unwrap();
        assert!(!route.is_direct);
        assert_eq!(route.scheme, "http");
        assert_eq!(route.host, "proxy.example");
        assert_eq!(route.port, 8080);
        assert_eq!(route.username, "u:1");
        assert_eq!(route.password, "p@ss#2");
        assert_eq!(
            route.proxy_url.as_deref(),
            Some("http://u%3A1:p%40ss%232@proxy.example:8080/")
        );
        assert!(!route.redacted_url.contains("p%40ss%232"));
        assert!(!route.redacted_url.contains("p@ss#2"));
    }

    #[test]
    fn checked_route_spec_resolves_default_ports_and_strips_ipv6_brackets() {
        let http_ctx = ResolverContext {
            proxy_url: Some("http://proxy.example:80".into()),
            ..Default::default()
        };
        let http_route = http_ctx.checked_route_spec().unwrap();
        assert!(!http_route.is_direct);
        assert_eq!(http_route.scheme, "http");
        assert_eq!(http_route.host, "proxy.example");
        assert_eq!(http_route.port, 80);
        assert_eq!(http_route.label, "proxy.example:80");

        let https_ctx = ResolverContext {
            proxy_url: Some("https://u:p@proxy.example:443".into()),
            ..Default::default()
        };
        let https_route = https_ctx.checked_route_spec().unwrap();
        assert!(!https_route.is_direct);
        assert_eq!(https_route.scheme, "https");
        assert_eq!(https_route.host, "proxy.example");
        assert_eq!(https_route.port, 443);
        assert_eq!(https_route.label, "proxy.example:443");
        assert_eq!(https_route.username, "u");
        assert_eq!(https_route.password, "p");

        let v6_ctx = ResolverContext {
            proxy_url: Some("socks5h://[::1]:9050".into()),
            ..Default::default()
        };
        let v6_route = v6_ctx.checked_route_spec().unwrap();
        assert!(!v6_route.is_direct);
        assert_eq!(v6_route.scheme, "socks5h");
        assert_eq!(v6_route.host, "::1");
        assert_eq!(v6_route.port, 9050);
        assert_eq!(v6_route.label, "[::1]:9050");
    }

    #[tokio::test]
    async fn always_proxy_blocks_direct_clients_and_loopback_3xx_redirect_leaks() {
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
                    let resp = "HTTP/1.1 302 Found\r\nLocation: https://third-party.example/file.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let loopback_only_check: ProxyRequiredCheck = Arc::new(|u| !is_loopback_url(u));
        let ctx = ResolverContext {
            proxy_url: None,
            proxy_required_check: Some(Arc::clone(&loopback_only_check)),
            ..Default::default()
        };

        // 1. build_resolver_client fails closed on remote URLs under Always-Proxy
        let Err(cli_err) = build_resolver_client("https://third-party.example/file.bin", &ctx, 10)
        else {
            panic!("build_resolver_client must fail closed under Always-Proxy");
        };
        assert!(matches!(cli_err, ResolverError::ProxyRequired(_)));

        // Loopback client builds cleanly
        let loop_url = format!("http://127.0.0.1:{port}/redir");
        let client = build_resolver_client(&loop_url, &ctx, 10).unwrap();
        let empty = HashMap::new();

        // 2. fetch_html_or_direct blocks 302 -> third-party.example BEFORE requesting it
        let mut jar = ManagedCookieJar::new();
        let err_fetch = fetch_html_or_direct(
            &client, &loop_url, &loop_url, "Test", &empty, &ctx, &mut jar, 65536,
        )
        .await
        .err()
        .expect("fetch_html_or_direct must block Always-Proxy 302 redirect");
        assert!(
            matches!(err_fetch, ResolverError::ProxyRequired(_)),
            "expected ProxyRequired from fetch_html_or_direct, got {err_fetch:?}"
        );

        // 3. probe_resolved_direct blocks 302 -> third-party.example BEFORE requesting it
        let err_probe = probe_resolved_direct(&client, &loop_url, &loop_url, &empty, &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(err_probe, ResolverError::ProxyRequired(_)),
            "expected ProxyRequired from probe_resolved_direct, got {err_probe:?}"
        );

        // 4. send_post_form (follow_redirects=true) blocks 302 -> third-party.example BEFORE requesting it
        let mut jar_post = ManagedCookieJar::new();
        let err_post = send_post_form(
            &client,
            &loop_url,
            &loop_url,
            &[("k".into(), "v".into())],
            &empty,
            true,
            &ctx,
            &mut jar_post,
        )
        .await
        .expect_err("send_post_form must block Always-Proxy 302 redirect");
        assert!(
            matches!(err_post, ResolverError::ProxyRequired(_)),
            "expected ProxyRequired from send_post_form, got {err_post:?}"
        );

        // 5. send_get_single blocks direct remote URL under Always-Proxy before DNS/HTTP
        let mut jar_get = ManagedCookieJar::new();
        let err_get = send_get_single(
            &client,
            &loop_url,
            "https://third-party.example/api",
            &empty,
            &ctx,
            &mut jar_get,
        )
        .await
        .expect_err("send_get_single must block Always-Proxy remote target");
        assert!(
            matches!(err_get, ResolverError::ProxyRequired(_)),
            "expected ProxyRequired from send_get_single, got {err_get:?}"
        );

        // 6. Even when ctx.proxy_url IS Some(valid), a loopback client has NO proxy configured,
        // so redirecting from loopback -> third-party.example MUST STILL be blocked!
        let ctx_with_proxy = ResolverContext {
            proxy_url: Some("socks5h://127.0.0.1:1080".into()),
            proxy_required_check: Some(loopback_only_check),
            ..Default::default()
        };
        let loop_cli_with_proxy = build_resolver_client(&loop_url, &ctx_with_proxy, 10).unwrap();
        let err_loop_leak = probe_resolved_direct(
            &loop_cli_with_proxy,
            &loop_url,
            &loop_url,
            &empty,
            &ctx_with_proxy,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err_loop_leak, ResolverError::ProxyRequired(_)),
            "loopback client redirecting to remote host must fail closed even when ctx.proxy_url is set, got {err_loop_leak:?}"
        );
    }

    #[test]
    fn encode_form_urlencoded_preserves_unreserved_keys_and_encodes_values() {
        let fields = vec![
            ("method_free".to_string(), "Free Download".to_string()),
            ("dl.id".to_string(), "a&b=c%20d".to_string()),
            ("form-key_1".to_string(), "val-1_2.3".to_string()),
        ];
        let encoded = encode_form_urlencoded(&fields);
        assert_eq!(
            encoded,
            "method_free=Free+Download&dl.id=a%26b%3Dc%2520d&form-key_1=val-1_2.3"
        );
        assert!(
            !encoded.contains("method%5Ffree"),
            "underscore in XFS/1Fichier form key must not be percent-encoded"
        );
    }

    #[test]
    fn is_attachment_disposition_checks_disposition_type_token_only() {
        assert!(is_attachment_disposition("attachment; filename=\"a.zip\""));
        assert!(is_attachment_disposition("ATTACHMENT"));
        assert!(is_attachment_disposition(
            "  Attachment ; filename*=UTF-8''file.bin"
        ));
        assert!(!is_attachment_disposition(
            "inline; filename=\"attachment.html\""
        ));
        assert!(!is_attachment_disposition(
            "inline; filename=\"my-attachment.pdf\""
        ));
        assert!(!is_attachment_disposition(""));
    }

    #[test]
    fn finalize_probed_headers_prefers_probed_cookie_header_when_non_empty() {
        let mut jar = ManagedCookieJar::new();
        jar.absorb_cookie_header("jar_cookie=1", "https://cdn2.other.org/file.bin");

        let mut extra = HashMap::new();
        extra.insert("Cookie".into(), "stale=1".into());
        let hdrs = finalize_probed_headers(
            &jar,
            extra.clone(),
            "https://cdn.example.com/file.bin",
            "https://cdn.example.com/file.bin",
            "fresh=2; token=xyz",
        );
        assert_eq!(
            hdrs.get("Cookie").map(String::as_str),
            Some("fresh=2; token=xyz")
        );

        let hdrs_same_site = finalize_probed_headers(
            &jar,
            extra.clone(),
            "https://cdn.example.com/file.bin",
            "https://cdn.example.com/file.bin",
            "",
        );
        assert_eq!(
            hdrs_same_site.get("Cookie").map(String::as_str),
            Some("stale=1")
        );

        let hdrs_cross_site = finalize_probed_headers(
            &jar,
            extra,
            "https://cdn.example.com/file.bin",
            "https://cdn2.other.org/file.bin",
            "",
        );
        assert_eq!(
            hdrs_cross_site.get("Cookie").map(String::as_str),
            Some("jar_cookie=1")
        );
    }

    #[test]
    fn check_proxy_required_fails_closed_under_always_proxy_without_callback() {
        let settings = AppSettings {
            proxy_mode: "always_proxy".into(),
            ..AppSettings::default()
        };
        let ctx = ResolverContext {
            settings,
            proxy_url: None,
            proxy_required_check: None,
            ..ResolverContext::default()
        };
        assert!(
            ctx.check_proxy_required("https://example.com/file.zip"),
            "always_proxy with no proxy_url and no callback must fail closed on remote URLs"
        );
        assert!(
            !ctx.check_proxy_required("http://127.0.0.1:8080/local.bin"),
            "loopback URLs must remain exempt from always_proxy"
        );

        // Even when `proxy_url` is set and `proxy_required_check` is None, a loopback initial
        // request uses an unproxied client and MUST install a hop guard blocking external 3xx!
        let ctx_with_proxy = ResolverContext {
            settings: AppSettings {
                proxy_mode: "always_proxy".into(),
                ..AppSettings::default()
            },
            proxy_url: Some("http://127.0.0.1:9999".into()),
            proxy_required_check: None,
            ..ResolverContext::default()
        };
        let guard = make_proxy_hop_guard_for(
            &ctx_with_proxy,
            "http://127.0.0.1:8080/start",
            "http://127.0.0.1:8080/start",
        )
        .expect("loopback origin under always_proxy must still install hop guard");
        assert!(guard("http://127.0.0.1:8080/next").is_ok());
        assert!(guard("https://public.example.com/leak").is_err());
    }
}
