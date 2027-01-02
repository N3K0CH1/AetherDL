// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Capture browser discovery, ad/tracker & subframe download gating, SSRF validation,
//! host-family anti-spoofing, probe JSON sanitization, and pre-intercept bypass policies.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use aether_core::fs_io::enforce_private_permissions;
use aether_core::models::{CaptureBrowserOption, VALID_CAPTURE_BROWSERS};
use aether_core::platform::{app_data_dir, is_executable_file};
use aether_core::proxy::DEBRID_CDN_DOMAINS;
use aether_core::quotas::host_key_from_url;
use aether_core::security::{
    is_internal_host, is_internal_url, normalize_host_dots, registrable_domain, sanitize_filename,
};

use crate::CaptureError;

pub const DEFAULT_CAPTURE_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub const HUMAN_GATE_BANNER_TEXT: &str = "Human verification required — complete the check in the browser window; AetherDL will capture the download automatically afterward";

pub const MAX_CAPTURE_COOLDOWN_SECONDS: u64 = 30 * 86_400;
const PREINTERCEPT_BYPASS_TTL: Duration = Duration::from_secs(300);

/// 13 known popunder / ad network domains.
pub const KNOWN_AD_DOMAIN_SUFFIXES: &[&str] = &[
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "exoclick.com",
    "hilltopads.net",
    "monetag.com",
    "acscdn.com",
    "onclickalgo.com",
    "doubleclick.net",
    "googlesyndication.com",
    "adnxs.com",
    "juicyads.com",
    "trafficjunky.com",
];

/// 4 CMP consent-banner script hosts blocked via CDP `Network.setBlockedURLs`.
pub const CMP_SCRIPT_DOMAIN_SUFFIXES: &[&str] = &[
    "fundingchoicesmessages.google.com",
    "quantcast.mgr.consensu.org",
    "cdn.cookielaw.org",
    "sdk.privacy-center.org",
];

/// 13 ad networks + 4 CMP scripts (both apex and wildcard subdomain patterns = 34 patterns).
pub const CDP_BLOCKED_AD_URL_PATTERNS: &[&str] = &[
    "*://*.popads.net/*",
    "*://popads.net/*",
    "*://*.popcash.net/*",
    "*://popcash.net/*",
    "*://*.propellerads.com/*",
    "*://propellerads.com/*",
    "*://*.exoclick.com/*",
    "*://exoclick.com/*",
    "*://*.hilltopads.net/*",
    "*://hilltopads.net/*",
    "*://*.monetag.com/*",
    "*://monetag.com/*",
    "*://*.acscdn.com/*",
    "*://acscdn.com/*",
    "*://*.onclickalgo.com/*",
    "*://onclickalgo.com/*",
    "*://*.doubleclick.net/*",
    "*://doubleclick.net/*",
    "*://*.googlesyndication.com/*",
    "*://googlesyndication.com/*",
    "*://*.adnxs.com/*",
    "*://adnxs.com/*",
    "*://*.juicyads.com/*",
    "*://juicyads.com/*",
    "*://*.trafficjunky.com/*",
    "*://trafficjunky.com/*",
    "*://*.fundingchoicesmessages.google.com/*",
    "*://fundingchoicesmessages.google.com/*",
    "*://*.quantcast.mgr.consensu.org/*",
    "*://quantcast.mgr.consensu.org/*",
    "*://*.cdn.cookielaw.org/*",
    "*://cdn.cookielaw.org/*",
    "*://*.sdk.privacy-center.org/*",
    "*://sdk.privacy-center.org/*",
];

const ALLOWED_AUTH_CHALLENGE_SUFFIXES: &[&str] = &[
    "cloudflare.com",
    "challenges.cloudflare.com",
    "hcaptcha.com",
    "recaptcha.net",
    "ddos-guard.net",
    "geetest.com",
    "arkoselabs.com",
    "friendlycaptcha.com",
    "google.com",
    "gstatic.com",
    "googleapis.com",
    "googleusercontent.com",
    "microsoftonline.com",
    "live.com",
];

const EXTRA_PREINTERCEPT_CDN_HOSTS: &[&str] = &[
    "drive.usercontent.google.com",
    "objects.githubusercontent.com",
    "r2.dev",
    "r2.cloudflarestorage.com",
    "backblazeb2.com",
    "s3.amazonaws.com",
    "b-cdn.net",
    "fikper-cdn.net",
    "fikper-cdn.com",
];

const EXTRA_KNOWN_FILE_HOSTS: &[&str] = &[
    "vikingfile.com",
    "vik1ngf1le.online",
    "vik1ngf1le.site",
    "vikingf1le.us.to",
    "vikingfile.org",
    "qiwi.gg",
    "spyderrock.com",
    "qiwi.lol",
    "1drv.ms",
    "onedrive.com",
    "bunkr.si",
    "bunkr.sk",
    "bunkr.cr",
    "bunkr.la",
    "bunkr.ph",
    "bunkr.black",
    "bunkr.red",
    "bunkr.ru",
    "bunkr.ac",
    "bunkr.cat",
    "bunkr.fi",
    "bunkr.is",
    "bunkr.pk",
    "bunkr.ps",
    "bunkr.ws",
    "bunkrr.su",
    "bunkr-albums.io",
    "cyberdrop.me",
    "cyberdrop.cr",
    "cyberdrop.cc",
    "cyberdrop.to",
    "filecrypt.cc",
    "filecrypt.co",
    "gofile.io",
    "pixeldrain.com",
    "1fichier.com",
    "mediafire.com",
    "mega.nz",
    "mega.co.nz",
    "rapidgator.net",
    "rg.to",
    "ddownload.com",
    "ddl.to",
    "katfile.com",
    "katfile.cloud",
    "katfile.online",
    "katfile.biz",
    "katfile.cc",
    "fileq.net",
];

const AD_SHORTENER_HOSTS: &[&str] = &[
    "ouo.io",
    "ouo.press",
    "shrinkme.io",
    "shrinkearn.com",
    "linkvertise.com",
    "link-target.net",
    "link-center.net",
    "link-to.net",
    "direct-link.net",
    "file-link.net",
    "loot-link.com",
    "lootdest.org",
    "lootdest.com",
    "lootlinks.co",
    "adf.ly",
    "bc.vc",
    "exe.io",
    "fc.lc",
    "gplinks.co",
    "gplinks.in",
    "za.gl",
    "shorte.st",
    "sh.st",
    "cuty.io",
    "clk.sh",
    "droplink.co",
    "shrink.pe",
];

const SINGLE_CONNECTION_HOSTS: &[&str] = &[
    "rapidgator.net",
    "rg.to",
    "1fichier.com",
    "ddownload.com",
    "ddl.to",
    "katfile.com",
    "katfile.cloud",
    "katfile.biz",
    "katfile.cc",
    "katfile.online",
    "nitroflare.com",
    "turbobit.net",
    "hitfile.net",
    "k2s.cc",
    "keep2share.cc",
    "fikper.com",
    "alfafile.net",
    "uploadgig.com",
    "filefactory.com",
    "mexashare.com",
];

const HOST_ALIAS_GROUPS: &[&[&str]] = &[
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
    &[
        "bunkr.si",
        "bunkr.sk",
        "bunkr.cr",
        "bunkr.la",
        "bunkr.ph",
        "bunkr.black",
        "bunkr.red",
        "bunkr.ru",
        "bunkr.ac",
        "bunkr.cat",
        "bunkr.fi",
        "bunkr.is",
        "bunkr.pk",
        "bunkr.ps",
        "bunkr.ws",
        "bunkrr.su",
        "bunkr-albums.io",
    ],
    &[
        "cyberdrop.me",
        "cyberdrop.cr",
        "cyberdrop.cc",
        "cyberdrop.to",
    ],
];

const GENERIC_SLD_NAMES: &[&str] = &[
    "files",
    "file",
    "cloud",
    "drive",
    "download",
    "downloads",
    "media",
    "video",
    "share",
    "data",
    "cdn",
    "link",
    "links",
    "site",
    "page",
    "host",
    "server",
    "storage",
    "upload",
    "uploads",
    "free",
    "direct",
    "example",
    "localhost",
    "test",
    "app",
    "web",
    "content",
    "static",
];

const AD_SLD_FALLBACK_TLDS: &[&str] = &[
    "shop", "click", "top", "buzz", "xyz", "icu", "cfd", "sbs", "cyou", "pw", "rest", "fun",
    "monster", "bar", "quest", "autos", "bond", "hair", "beauty", "skin", "makeup", "boats",
    "homes",
];

/// Shared-hosting and multi-tenant public suffixes (longest suffixes first) where distinct
/// tenant subdomains are completely independent sites and MUST NOT match each other or other TLDs.
const SHARED_HOSTING_SUFFIXES: &[&str] = &[
    "blob.core.windows.net",
    "s3.amazonaws.com",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "onrender.com",
    "herokuapp.com",
    "appspot.com",
    "azurewebsites.net",
    "firebaseapp.com",
    "web.app",
    "cloudfront.net",
    "amazonaws.com",
    "r2.dev",
    "blogspot.com",
    "fly.dev",
    "railway.app",
    "glitch.me",
    "surge.sh",
    "neocities.org",
    "eu.org",
    "us.to",
    "uk.to",
];

const EXTRA_MULTI_LABEL_TLDS: &[&str] = &["com.ar"];

fn policy_registrable_domain(raw_host: &str) -> String {
    let host = normalize_host_dots(raw_host);
    if host.is_empty() {
        return host;
    }
    let mut best_suffix: Option<&str> = None;
    for &suffix in SHARED_HOSTING_SUFFIXES
        .iter()
        .chain(EXTRA_MULTI_LABEL_TLDS.iter())
    {
        if (host == suffix
            || host
                .strip_suffix(suffix)
                .and_then(|p| p.strip_suffix('.'))
                .is_some())
            && best_suffix.is_none_or(|prev| suffix.len() > prev.len())
        {
            best_suffix = Some(suffix);
        }
    }
    if let Some(suffix) = best_suffix {
        if host == suffix {
            return host;
        }
        if let Some(prefix) = host.strip_suffix(suffix).and_then(|p| p.strip_suffix('.')) {
            let label = prefix.rsplit('.').next().unwrap_or("");
            if !label.is_empty() {
                return format!("{label}.{suffix}");
            }
        }
    }
    registrable_domain(&host)
}

const PREINTERCEPT_NON_DL_PREFIXES: &[&str] = &[
    "/captcha",
    "/download/captcha",
    "/download/index",
    "/download/wait",
    "/download/free",
    "/download/started",
    "/download/start",
    "/download/premium",
    "/download/slow",
    "/download/fast",
    "/download/regular",
    "/download/prepare",
    "/download/limit",
    "/download/error",
    "/download/check",
    "/download/confirm",
    "/verify",
    "/login",
    "/auth",
    "/register",
    "/premium",
    "/cdn-cgi/",
];

const PREINTERCEPT_NON_DL_SEGMENTS: &[&str] = &[
    "captcha", "index", "wait", "free", "started", "start", "premium", "slow", "fast", "regular",
    "prepare", "limit", "error", "check", "confirm", "app", "apps", "client", "desktop", "mobile",
    "help", "faq", "guide", "terms", "privacy", "login", "register",
];

const PREINTERCEPT_HTML_EXTS: &[&str] = &[".html", ".htm", ".php", ".asp", ".aspx", ".jsp"];

pub const PREINTERCEPT_BIN_EXTS: &[&str] = &[
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
    ".tgz",
    ".xz",
    ".txz",
    ".bz2",
    ".zst",
    ".lz4",
    ".iso",
    ".img",
    ".dmg",
    ".exe",
    ".msi",
    ".deb",
    ".rpm",
    ".apk",
    ".appimage",
    ".flatpak",
    ".bin",
    ".run",
    ".jar",
    ".whl",
    ".pkg",
    ".mp4",
    ".mkv",
    ".webm",
    ".avi",
    ".mov",
    ".m4v",
    ".flv",
    ".wmv",
    ".ts",
    ".mp3",
    ".flac",
    ".wav",
    ".m4a",
    ".ogg",
    ".opus",
    ".aac",
    ".pdf",
    ".epub",
    ".cbz",
    ".cbr",
];

const PREINTERCEPT_HTML_SUBDOMAINS: &[&str] = &[
    "www.", "app.", "my.", "get.", "m.", "eu.", "us.", "account.", "auth.", "login.",
];

const PREINTERCEPT_XFS_NON_FILE_TAILS: &[&str] =
    &["view", "edit", "preview", "share", "info", "embed", "watch"];

const PREINTERCEPT_TOKEN_QUERY_KEYS: &[&str] = &[
    "key",
    "token",
    "hash",
    "sig",
    "expires",
    "download",
    "attachment",
    "file",
];

const NON_DOWNLOAD_MIMES: &[&str] = &[
    "",
    "text/html",
    "application/xhtml+xml",
    "text/plain",
    "text/css",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "application/json",
    "application/xml",
    "text/xml",
    "image/svg+xml",
    "application/wasm",
    "application/x-protobuf",
    "application/protobuf",
    "application/ocsp-response",
];

static PREINTERCEPT_BYPASS_CACHE: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();

fn bypass_cache() -> &'static Mutex<HashMap<String, Instant>> {
    PREINTERCEPT_BYPASS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn host_matches_domain(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn extract_normalized_host(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("://")
        && let Ok(u) = Url::parse(trimmed)
    {
        return u.host_str().map(normalize_host_dots).unwrap_or_default();
    }
    let no_path = trimmed.split(['/', '?', '#']).next().unwrap_or(trimmed);
    let no_user = no_path.rsplit('@').next().unwrap_or(no_path);
    let host_only = if no_user.starts_with('[') {
        no_user
            .find(']')
            .map(|end| &no_user[1..end])
            .unwrap_or(no_user)
    } else {
        no_user.split(':').next().unwrap_or(no_user)
    };
    normalize_host_dots(host_only)
}

pub fn is_known_cdn_host(host: &str) -> bool {
    let h = normalize_host_dots(host);
    if h.is_empty() {
        return false;
    }
    DEBRID_CDN_DOMAINS
        .iter()
        .chain(EXTRA_PREINTERCEPT_CDN_HOSTS.iter())
        .any(|d| host_matches_domain(&h, d))
}

pub fn is_known_file_host(url: &str) -> bool {
    if !host_key_from_url(url).is_empty() {
        return true;
    }
    let h = extract_normalized_host(url);
    if h.is_empty() {
        return false;
    }
    EXTRA_KNOWN_FILE_HOSTS
        .iter()
        .any(|d| host_matches_domain(&h, d))
}

pub fn is_ad_shortener_url(url: &str) -> bool {
    let h = extract_normalized_host(url);
    !h.is_empty()
        && AD_SHORTENER_HOSTS
            .iter()
            .any(|d| host_matches_domain(&h, d))
}

pub fn is_direct_binary_extension(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url.trim()) else {
        return false;
    };
    let path_low = parsed.path().to_ascii_lowercase();
    if PREINTERCEPT_BIN_EXTS
        .iter()
        .any(|ext| path_low.ends_with(ext))
    {
        return true;
    }
    split_ext_re().is_match(&path_low)
}

fn split_ext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\.(?:\d{3}|r\d{2})$").unwrap())
}

fn ad_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:^|[.-])(?:popunder|pop-?ads?|adserver|adtrack|adclick|clicktrack)(?:[.-]|$)",
        )
        .unwrap()
    })
}

fn server_subdomain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:(?:pr|dl|fs|cdn|store|storage|download|files|get|srv|server|node|edge|sv|st|hd|up|ww|box|vol|disk|data|direct|free|fast|ddl|fq|de|nl|fr|uk|sg|jp|eu|us)\d+|[a-z]{1,2}\d+|[a-z]-\d*|(?:pr|dl|fs|cdn|store|storage|download|files|srv|server|node|edge))[.-]")
            .unwrap()
    })
}

fn same_host_dl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^/download/([a-z0-9_-]{4,})/?$").unwrap())
}

fn trailing_dl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^/[a-z0-9_-]{4,}/download/?$").unwrap())
}

fn xfs_storage_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^/d/[a-z0-9_-]{12,}/([^/]+)$").unwrap())
}

fn valid_host_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9._-]{2,64}$").unwrap())
}

/// Detect whether `host` has a DGA-style ad redirect SLD on `.shop`/`.click`/`.top`/`.buzz`.
fn is_dga_ad_host(host: &str) -> bool {
    let Some((prefix, tld)) = host.rsplit_once('.') else {
        return false;
    };
    if !matches!(tld, "shop" | "click" | "top" | "buzz") {
        return false;
    }
    let sld = prefix.rsplit('.').next().unwrap_or("");
    if sld.len() < 8
        || !sld
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    let alpha_count = sld.bytes().filter(|b| b.is_ascii_lowercase()).count();
    let digit_count = sld.bytes().filter(|b| b.is_ascii_digit()).count();
    alpha_count >= 1 && digit_count >= 1 && (sld.len() >= 12 || digit_count >= 2)
}

/// Return true if `url` points to a known ad network, popunder, tracker, or CMP script host.
/// Avoids false positives on normal words (e.g. `download`, `broadband`, `shadow`, `adapter`, `upload`).
pub fn is_ad_or_tracker_url(url: &str) -> bool {
    let host = extract_normalized_host(url);
    if host.is_empty() {
        return false;
    }
    // Check explicit CMP script domains first (even under google.com etc.)
    if CMP_SCRIPT_DOMAIN_SUFFIXES
        .iter()
        .any(|d| host_matches_domain(&host, d))
    {
        return true;
    }
    // Never falsely block recognized file hosts or Debrid CDNs
    if is_known_file_host(url) || is_known_cdn_host(&host) {
        return false;
    }
    if KNOWN_AD_DOMAIN_SUFFIXES
        .iter()
        .any(|d| host_matches_domain(&host, d))
    {
        return true;
    }
    if is_dga_ad_host(&host) {
        return true;
    }
    ad_label_re().is_match(&host)
}

/// Exact registrable/family host matching preventing cross-TLD (`dropbox.com` != `dropbox.xyz`),
/// shared-hosting (`1fichier.pages.dev` != `1fichier.com`, `victim.github.io` != `attacker.github.io`),
/// and substring (`a-bunkr.com` != `c-bunkr.org`) spoofing.
pub fn same_host_family(a: &str, b: &str) -> bool {
    let ha = extract_normalized_host(a);
    let hb = extract_normalized_host(b);
    if ha.is_empty() || hb.is_empty() {
        return false;
    }
    let reg_a = policy_registrable_domain(&ha);
    let reg_b = policy_registrable_domain(&hb);
    if reg_a.is_empty() || reg_b.is_empty() {
        return false;
    }
    if reg_a == reg_b {
        return true;
    }
    for group in HOST_ALIAS_GROUPS {
        if group.contains(&reg_a.as_str()) && group.contains(&reg_b.as_str()) {
            return true;
        }
    }
    // Domains in explicit alias groups or pinned single-TLD filehosts MUST NOT cross-match
    // unrelated TLDs (e.g. dropbox.com vs dropbox.xyz, mediafire.com vs mediafire.online).
    const PINNED_SINGLE_TLD_HOSTS: &[&str] = &[
        "1fichier.com",
        "mediafire.com",
        "pixeldrain.com",
        "gofile.io",
        "workupload.com",
        "krakenfiles.com",
        "filebin.net",
        "catbox.moe",
        "swisstransfer.com",
        "fileq.net",
        "usersdrive.com",
        "datanodes.to",
        "qiwi.gg",
    ];
    if HOST_ALIAS_GROUPS
        .iter()
        .any(|g| g.contains(&reg_a.as_str()) || g.contains(&reg_b.as_str()))
        || PINNED_SINGLE_TLD_HOSTS.contains(&reg_a.as_str())
        || PINNED_SINGLE_TLD_HOSTS.contains(&reg_b.as_str())
    {
        return false;
    }
    let (sld_a, tld_a) = reg_a.split_once('.').unwrap_or(("", ""));
    let (sld_b, tld_b) = reg_b.split_once('.').unwrap_or(("", ""));
    !sld_a.is_empty()
        && sld_a == sld_b
        && sld_a.len() >= 4
        && !tld_a.contains('.')
        && !tld_b.contains('.')
        && !SHARED_HOSTING_SUFFIXES.contains(&reg_a.as_str())
        && !SHARED_HOSTING_SUFFIXES.contains(&reg_b.as_str())
        && !SHARED_HOSTING_SUFFIXES.contains(&tld_a)
        && !SHARED_HOSTING_SUFFIXES.contains(&tld_b)
        && !GENERIC_SLD_NAMES.contains(&sld_a)
        && !AD_SLD_FALLBACK_TLDS.contains(&tld_a)
        && !AD_SLD_FALLBACK_TLDS.contains(&tld_b)
}

fn is_extra_internal_capture_host(raw_host: &str) -> bool {
    let h = normalize_host_dots(raw_host);
    matches!(
        h.as_str(),
        "localhost4"
            | "localhost4.localdomain4"
            | "localhost6"
            | "localhost6.localdomain6"
            | "ip6-localhost"
            | "ip6-loopback"
            | "metadata.goog"
    ) || h.ends_with(".localhost4")
        || h.ends_with(".localhost6")
        || h.ends_with(".ip6-localhost")
        || h.ends_with(".ip6-loopback")
        || h.ends_with(".metadata.goog")
}

/// Validate a capture target URL strictly against the immutable original capture URL `orig_url`.
/// Blocks non-http(s) schemes and internal/loopback/link-local/metadata SSRF targets unless `orig_url`
/// itself was explicitly an internal URL.
pub fn validate_capture_target_url(orig_url: &str, target_url: &str) -> Result<Url, CaptureError> {
    let clean = target_url.trim();
    if clean.is_empty() {
        return Err(CaptureError::InvalidUrl("empty target URL".into()));
    }
    if clean.chars().any(|c| c.is_control()) {
        return Err(CaptureError::InvalidUrl(
            "control character in target URL".into(),
        ));
    }
    let parsed =
        Url::parse(clean).map_err(|e| CaptureError::InvalidUrl(format!("malformed URL: {e}")))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(CaptureError::InvalidUrl(format!(
            "blocked unsupported scheme: {scheme}"
        )));
    }
    let Some(host) = parsed.host_str() else {
        return Err(CaptureError::InvalidUrl("URL missing hostname".into()));
    };
    let target_is_internal =
        is_internal_host(host) || is_extra_internal_capture_host(host) || is_internal_url(clean);
    if target_is_internal {
        let orig_clean = orig_url.trim();
        let orig_explicitly_internal = !orig_clean.is_empty()
            && Url::parse(orig_clean)
                .map(|u| {
                    matches!(u.scheme(), "http" | "https")
                        && u.host_str()
                            .map(|h| is_internal_host(h) || is_extra_internal_capture_host(h))
                            .unwrap_or(false)
                })
                .unwrap_or(false);
        if !orig_explicitly_internal {
            return Err(CaptureError::InvalidUrl(format!(
                "blocked internal/loopback SSRF target ({host}) from remote capture origin"
            )));
        }
    }
    Ok(parsed)
}

/// Return true if `target_url` is a blocked non-http(s) scheme, malformed, or internal capture
/// target given immutable `orig_url`. Empty strings return `false`.
pub fn is_blocked_internal_capture_target(target_url: &str, orig_url: &str) -> bool {
    let clean = target_url.trim();
    if clean.is_empty() {
        return false;
    }
    validate_capture_target_url(orig_url, clean).is_err()
}

/// Parse filename from an HTTP `Content-Disposition` header (supporting RFC 5987 `filename*=` and `filename=`).
pub fn parse_content_disposition(header: &str) -> Option<String> {
    let h = header.trim();
    if h.is_empty() {
        return None;
    }
    // RFC 5987 `filename*=UTF-8''...`
    static CD_EXT_RE: OnceLock<Regex> = OnceLock::new();
    static CD_QUOTED_RE: OnceLock<Regex> = OnceLock::new();
    static CD_BARE_RE: OnceLock<Regex> = OnceLock::new();

    let ext_re = CD_EXT_RE.get_or_init(|| {
        Regex::new(r#"(?i)filename\*\s*=\s*(?:UTF-8''|utf-8''|[^']*''?)([^;\r\n]+)"#).unwrap()
    });
    if let Some(cap) = ext_re.captures(h) {
        let raw = cap.get(1)?.as_str().trim().trim_matches('"');
        let decoded = percent_decode_utf8(raw);
        let clean = sanitize_filename(&decoded);
        if !clean.is_empty() && clean != "download" {
            return Some(clean);
        }
    }
    let quoted_re =
        CD_QUOTED_RE.get_or_init(|| Regex::new(r#"(?i)filename\s*=\s*"([^"\r\n]+)""#).unwrap());
    if let Some(cap) = quoted_re.captures(h) {
        let raw = cap.get(1)?.as_str().trim();
        if !raw.is_empty() {
            return Some(sanitize_filename(raw));
        }
    }
    let bare_re =
        CD_BARE_RE.get_or_init(|| Regex::new(r#"(?i)filename\s*=\s*([^;\r\n"]+)"#).unwrap());
    if let Some(cap) = bare_re.captures(h) {
        let raw = cap.get(1)?.as_str().trim();
        if !raw.is_empty() {
            return Some(sanitize_filename(raw));
        }
    }
    None
}

pub(crate) fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Return true when the HTTP `Content-Disposition` disposition-type token (before `;`) is `attachment`.
pub fn is_attachment_content_disposition(content_disposition: &str) -> bool {
    content_disposition
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("attachment")
}

/// Classify whether an HTTP response represents a binary/attachment file download.
/// Excludes HTML, JS, CSS, `*+json`, `*+xml`, protobuf, OCSP responses, fonts, and inline PDFs.
pub fn is_binary_download_response(url: &str, mime: &str, content_disposition: &str) -> bool {
    let clean_url = url.trim();
    if clean_url.is_empty() {
        return false;
    }
    if let Ok(parsed) = Url::parse(clean_url) {
        if !matches!(parsed.scheme(), "http" | "https") {
            return false;
        }
    } else {
        return false;
    }
    if is_ad_or_tracker_url(clean_url) {
        return false;
    }

    let ctype = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let cd_name = parse_content_disposition(content_disposition);

    let is_non_dl_mime = NON_DOWNLOAD_MIMES.contains(&ctype.as_str())
        || ctype.ends_with("+json")
        || ctype.ends_with("+xml")
        || ctype.starts_with("application/font-")
        || ctype.starts_with("application/x-font-")
        || ctype.starts_with("font/");
    let is_attachment = is_attachment_content_disposition(content_disposition);
    let is_html = matches!(ctype.as_str(), "text/html" | "application/xhtml+xml");
    let is_inline_pdf = ctype == "application/pdf" && !is_attachment;

    if is_inline_pdf {
        return false;
    }
    if is_attachment && !is_html {
        return true;
    }
    if cd_name.is_some() && !is_non_dl_mime && ctype != "application/pdf" {
        return true;
    }
    (ctype.starts_with("application/")
        || ctype.starts_with("video/")
        || ctype.starts_with("audio/")
        || ctype.starts_with("binary/"))
        && !is_non_dl_mime
        && ctype != "application/pdf"
}

#[derive(Debug, Clone, Default)]
pub struct CdpResponseClassification {
    pub is_download: bool,
    pub filename: String,
    pub content_length: u64,
    pub supports_range: bool,
}

/// Inspect CDP `Fetch.requestPaused` Response-stage headers to detect real file downloads host-agnostically.
pub fn classify_cdp_response_download(
    url: &str,
    status_code: u16,
    response_headers: &HashMap<String, String>,
    method: &str,
    orig_url: &str,
) -> CdpResponseClassification {
    let mut out = CdpResponseClassification::default();
    if !method.eq_ignore_ascii_case("GET") {
        return out;
    }
    if status_code != 200 && status_code != 206 {
        return out;
    }
    if validate_capture_target_url(orig_url, url).is_err() || is_ad_or_tracker_url(url) {
        return out;
    }

    let mut hdrs: HashMap<String, String> = HashMap::with_capacity(response_headers.len());
    for (k, v) in response_headers {
        let kl = k.trim().to_ascii_lowercase();
        if !kl.is_empty() {
            hdrs.insert(kl, v.trim().to_string());
        }
    }

    let raw_cdisp = hdrs
        .get("content-disposition")
        .map(String::as_str)
        .unwrap_or("");
    let raw_ctype = hdrs.get("content-type").map(String::as_str).unwrap_or("");
    let ctype = raw_ctype
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let cd_name = parse_content_disposition(raw_cdisp);

    let mut clen: u64 = hdrs
        .get("content-length")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    if clen == 0
        && status_code == 206
        && let Some(cr) = hdrs.get("content-range")
        && let Some((_, tot)) = cr.rsplit_once('/')
        && let Ok(n) = tot.trim().parse::<u64>()
    {
        clen = n;
    }
    let supports_range = hdrs
        .get("accept-ranges")
        .map(|s| s.to_ascii_lowercase().contains("bytes"))
        .unwrap_or(false)
        || status_code == 206;

    let is_attachment = is_attachment_content_disposition(raw_cdisp);
    let is_html = matches!(ctype.as_str(), "text/html" | "application/xhtml+xml");
    let binary_ok = is_binary_download_response(url, raw_ctype, raw_cdisp);

    // For bare binary MIME without Content-Disposition attachment/filename, require clen == 0 or >= 16 KiB
    let is_dl = (is_attachment && !is_html)
        || (cd_name.is_some() && binary_ok)
        || (binary_ok && (clen == 0 || clen >= 16_384));

    out.is_download = is_dl;
    out.filename = cd_name.unwrap_or_default();
    out.content_length = clen;
    out.supports_range = supports_range;
    out
}

/// Unified subframe download gating: blocks third-party malicious subframes, ad networks,
/// SSRF internal targets, and non-binary disguised responses while permitting same-family,
/// recognized filehosters, and trusted CDN downloads.
pub fn is_allowed_subframe_download(
    orig_url: &str,
    target_url: &str,
    content_disposition: &str,
    mime: &str,
) -> bool {
    let Ok(parsed) = validate_capture_target_url(orig_url, target_url) else {
        return false;
    };
    if is_ad_or_tracker_url(target_url) {
        return false;
    }
    // When response metadata is supplied, enforce binary/attachment classification too.
    if (!content_disposition.trim().is_empty() || !mime.trim().is_empty())
        && !is_binary_download_response(target_url, mime, content_disposition)
    {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if is_known_cdn_host(host) || is_known_file_host(target_url) {
        return true;
    }
    if same_host_family(orig_url, target_url) {
        return true;
    }
    // Allow verified public raw-IPv4 XFS storage-node downloads (/d/, /dl/, /cgi-bin/dl.cgi)
    // while keeping internal/private IPs and arbitrary untrusted third-party domains blocked.
    let norm_host = normalize_host_dots(host);
    if norm_host.parse::<std::net::Ipv4Addr>().is_ok() && !is_internal_host(&norm_host) {
        let path_low = parsed.path().to_ascii_lowercase();
        if path_low.contains("/d/")
            || path_low.contains("/dl/")
            || path_low.contains("/cgi-bin/dl.cgi")
        {
            return true;
        }
    }
    false
}

/// Allow same-site / host-alias redirects and human-verification/auth origins; block third-party ad popups.
pub fn is_allowed_capture_navigation(target_url: &str, base_url: &str) -> bool {
    let clean = target_url.trim();
    if clean.is_empty() {
        return true;
    }
    let low = clean.to_ascii_lowercase();
    if low == "about:blank" || low.starts_with("about:blank#") || low.starts_with("about:srcdoc") {
        return true;
    }
    let Ok(parsed) = validate_capture_target_url(base_url, clean) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let norm_host = normalize_host_dots(host);
    if is_ad_or_tracker_url(clean) {
        return false;
    }
    if ALLOWED_AUTH_CHALLENGE_SUFFIXES
        .iter()
        .any(|d| host_matches_domain(&norm_host, d))
    {
        return true;
    }
    same_host_family(base_url, clean)
}

/// Return true if a browser-level GET request is unmistakably the final file download URL.
#[allow(clippy::too_many_arguments)]
pub fn is_preintercept_download_url(
    url: &str,
    orig_url: &str,
    current_url: &str,
    is_redirect: bool,
    method: &str,
    redirect_from_method: &str,
    redirect_from_url: &str,
) -> bool {
    if !method.eq_ignore_ascii_case("GET") {
        return false;
    }
    let Ok(parsed) = validate_capture_target_url(orig_url, url) else {
        return false;
    };
    if is_ad_or_tracker_url(url) {
        return false;
    }
    let host = normalize_host_dots(parsed.host_str().unwrap_or(""));
    if host.is_empty() {
        return false;
    }
    if ALLOWED_AUTH_CHALLENGE_SUFFIXES
        .iter()
        .any(|d| host_matches_domain(&host, d))
        && host != "drive.usercontent.google.com"
    {
        return false;
    }

    let path_low = parsed.path().to_ascii_lowercase();
    if path_low.contains("/cdn-cgi/")
        || PREINTERCEPT_NON_DL_PREFIXES.iter().any(|p| {
            if p.ends_with('/') {
                path_low.starts_with(p)
            } else {
                path_low == *p
                    || (path_low.starts_with(p) && path_low.as_bytes().get(p.len()) == Some(&b'/'))
            }
        })
    {
        return false;
    }
    if PREINTERCEPT_HTML_EXTS
        .iter()
        .any(|ext| path_low.ends_with(ext))
    {
        return false;
    }

    let query_items: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_ascii_lowercase()))
        .collect();
    if query_items.iter().any(|(k, _)| {
        matches!(
            k.as_str(),
            "client_id"
                | "redirect_uri"
                | "response_type"
                | "oauth_token"
                | "samlrequest"
                | "code_challenge"
        )
    }) {
        return false;
    }
    if [
        "/oauth",
        "/sso/",
        "/authorize",
        "/callback",
        "/signin",
        "/sign-in",
    ]
    .iter()
    .any(|seg| path_low.contains(seg))
    {
        return false;
    }

    let has_attachment_query = query_items.iter().any(|(k, v)| {
        matches!(
            k.as_str(),
            "response-content-disposition" | "content-disposition" | "disposition"
        ) && v.contains("attachment")
    });
    let has_bare_download_flag = query_items.iter().any(|(k, v)| {
        matches!(k.as_str(), "download" | "dl" | "attachment")
            && matches!(v.as_str(), "" | "1" | "true" | "yes")
    });
    let has_token_query = query_items
        .iter()
        .any(|(k, v)| PREINTERCEPT_TOKEN_QUERY_KEYS.contains(&k.as_str()) && !v.is_empty())
        || has_attachment_query
        || has_bare_download_flag;

    let orig_parsed = Url::parse(orig_url).ok();
    let orig_host = orig_parsed
        .as_ref()
        .and_then(|u| u.host_str())
        .map(normalize_host_dots)
        .unwrap_or_default();
    let orig_path = orig_parsed
        .as_ref()
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_else(|| "/".into());
    let orig_query = orig_parsed.as_ref().and_then(|u| u.query()).unwrap_or("");
    if !orig_host.is_empty()
        && host == orig_host
        && path_low == orig_path
        && parsed.query().unwrap_or("") == orig_query
    {
        return false;
    }

    let mut is_cdn_host = is_known_cdn_host(&host);
    if host == "drive.usercontent.google.com" {
        let has_gdrive_confirm = query_items
            .iter()
            .any(|(k, v)| matches!(k.as_str(), "confirm" | "uuid") && !v.is_empty());
        if !has_gdrive_confirm {
            is_cdn_host = false;
        }
    }
    let is_server_sub = !PREINTERCEPT_HTML_SUBDOMAINS
        .iter()
        .any(|p| host.starts_with(p))
        && server_subdomain_re().is_match(&host);

    if path_low.starts_with("/file/")
        && !(is_cdn_host || is_server_sub || has_attachment_query || has_bare_download_flag)
    {
        return false;
    }

    let cur_host = extract_normalized_host(current_url);
    let reg_target = policy_registrable_domain(&host);
    let same_site = (!orig_host.is_empty() && reg_target == policy_registrable_domain(&orig_host))
        || (!cur_host.is_empty() && reg_target == policy_registrable_domain(&cur_host));
    let same_family = same_site
        || (!orig_host.is_empty() && same_host_family(&host, &orig_host))
        || (!cur_host.is_empty() && same_host_family(&host, &cur_host));

    if is_cdn_host || has_attachment_query {
        return true;
    }
    let non_file_api_tail = ["/info", "/thumbnail", "/preview", "/status", "/check"]
        .iter()
        .any(|t| path_low.ends_with(t));

    if same_site && host != orig_host && is_server_sub && path_low != "/" && !non_file_api_tail {
        return true;
    }
    if (orig_host.is_empty() || host != orig_host)
        && is_server_sub
        && !non_file_api_tail
        && (path_low.contains("/dl/")
            || path_low.contains("/download")
            || path_low.contains("/d/")
            || path_low.contains("/get/")
            || path_low.contains("/cgi-bin/dl.cgi")
            || (has_token_query && same_family))
    {
        return true;
    }
    if path_low.contains("/cgi-bin/dl.cgi/") || path_low.ends_with("/cgi-bin/dl.cgi") {
        return true;
    }
    if let Some(cap) = xfs_storage_re().captures(&path_low)
        && !non_file_api_tail
    {
        let xfs_tail = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        if !xfs_tail.is_empty()
            && !PREINTERCEPT_XFS_NON_FILE_TAILS.contains(&xfs_tail)
            && (is_server_sub || same_site || xfs_tail.contains('.'))
        {
            return true;
        }
    }
    if (path_low.starts_with("/api/file/") || path_low.starts_with("/api/files/"))
        && !non_file_api_tail
    {
        return true;
    }
    if same_site && !orig_host.is_empty() {
        if let Some(cap) = same_host_dl_re().captures(&path_low) {
            let seg = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            if !PREINTERCEPT_NON_DL_SEGMENTS.contains(&seg) {
                return true;
            }
        }
        if trailing_dl_re().is_match(&path_low) {
            return true;
        }
    }

    let is_split_ext = split_ext_re().is_match(&path_low);
    if (PREINTERCEPT_BIN_EXTS
        .iter()
        .any(|ext| path_low.ends_with(ext))
        || is_split_ext)
        && ((!orig_host.is_empty() && host != orig_host)
            || is_redirect
            || path_low.contains("/download")
            || path_low.contains("/dl/")
            || path_low.contains("/d/")
            || path_low.contains("/get/")
            || path_low.contains("/cgi-bin/dl.cgi")
            || has_token_query)
    {
        return true;
    }

    if host.parse::<std::net::Ipv4Addr>().is_ok()
        && (path_low.contains("/d/")
            || path_low.contains("/dl/")
            || path_low.contains("/files/")
            || path_low.contains("/download")
            || path_low.contains("/cgi-bin/dl.cgi"))
    {
        return true;
    }

    if is_redirect {
        if same_site && !cur_host.is_empty() && host != cur_host && is_server_sub {
            return true;
        }
        if path_low.contains("/download")
            || path_low.contains("/dl/")
            || path_low.contains("/d/")
            || path_low.contains("/cdn/")
            || path_low.contains("/cgi-bin/dl.cgi")
            || has_token_query
        {
            return true;
        }
        if redirect_from_method.eq_ignore_ascii_case("POST") {
            let prev_parsed = Url::parse(redirect_from_url).ok();
            let prev_host = prev_parsed
                .as_ref()
                .and_then(|u| u.host_str())
                .map(normalize_host_dots)
                .unwrap_or_default();
            let prev_path = prev_parsed
                .as_ref()
                .map(|u| u.path().to_ascii_lowercase())
                .unwrap_or_else(|| "/".into());
            let prev_is_auth = ["/captcha", "/login", "/auth", "/verify", "/register"]
                .iter()
                .any(|tok| prev_path.contains(tok));
            let next_is_auth = [
                "/login",
                "/auth",
                "/register",
                "/captcha",
                "/verify",
                "/account",
                "/user",
            ]
            .iter()
            .any(|tok| path_low.starts_with(tok));
            if !prev_host.is_empty()
                && !host.starts_with("www.")
                && path_low != "/"
                && !prev_is_auth
                && !next_is_auth
                && (host != prev_host
                    || (path_low != prev_path
                        && (path_low.contains("/d/")
                            || path_low.contains("/dl/")
                            || path_low.contains("/cgi-bin/dl.cgi")
                            || path_low.contains("/files/")
                            || has_token_query
                            || PREINTERCEPT_BIN_EXTS
                                .iter()
                                .any(|ext| path_low.ends_with(ext))
                            || is_split_ext)))
            {
                return true;
            }
        }
    }

    false
}

/// Return true if a single-connection host uses strict single-use tokens that should remain
/// in browser streaming mode on Response stage (unless premium multi-chunk is enabled or Debrid CDN).
pub fn should_keep_browser_stream(
    orig_url: &str,
    final_url: &str,
    premium_multi_chunk: bool,
) -> bool {
    if premium_multi_chunk {
        return false;
    }
    let fin_host = extract_normalized_host(final_url);
    if DEBRID_CDN_DOMAINS
        .iter()
        .any(|d| host_matches_domain(&fin_host, d))
    {
        return false;
    }
    for u in [orig_url, final_url] {
        let h = extract_normalized_host(u);
        if !h.is_empty()
            && SINGLE_CONNECTION_HOSTS
                .iter()
                .any(|tok| host_matches_domain(&h, tok))
        {
            return true;
        }
    }
    false
}

/// Return true when capture should start hidden-first via the Guided Capture Flow Assistant.
pub fn should_use_hidden_first(url: &str, error_text: &str) -> bool {
    let clean = url.trim();
    if !(clean.starts_with("http://") || clean.starts_with("https://")) {
        return false;
    }
    if is_ad_shortener_url(clean) {
        return false;
    }
    let low_err = error_text.to_ascii_lowercase();
    for marker in [
        "sign-in",
        "sign in",
        "login required",
        "folder is password-protected",
        "you need access",
    ] {
        if low_err.contains(marker) {
            return false;
        }
    }
    true
}

/// Return true if a pre-intercept failure reason indicates single-slot contention (e.g. Fileq/XFS 503/429/509).
pub fn is_slot_contention_reason(reason: &str) -> bool {
    let low = reason.to_ascii_lowercase();
    if ["404", "410", "not found", "expired", "deleted"]
        .iter()
        .any(|t| low.contains(t))
    {
        return false;
    }
    [
        "503",
        "429",
        "509",
        "too many",
        "limit",
        "parallel",
        "slot busy",
        "already downloading",
        "simultaneous",
        "concurrent",
    ]
    .iter()
    .any(|tok| low.contains(tok))
}

/// Derive a clean filename for a pre-intercepted URL before Content-Disposition arrives.
pub fn guess_preintercept_filename(url: &str, orig_url: &str) -> String {
    for cand in [url, orig_url] {
        if let Ok(parsed) = Url::parse(cand.trim()) {
            for (k, v) in parsed.query_pairs() {
                if matches!(
                    k.to_ascii_lowercase().as_str(),
                    "response-content-disposition" | "content-disposition"
                ) && !v.is_empty()
                    && let Some(cd_name) = parse_content_disposition(&v)
                {
                    return cd_name;
                }
            }
        }
    }
    for cand in [url, orig_url] {
        if let Ok(parsed) = Url::parse(cand.trim()) {
            let decoded_path = percent_decode_utf8(parsed.path());
            if let Some(seg) = decoded_path.rsplit('/').find(|s| !s.is_empty()) {
                let low = seg.to_ascii_lowercase();
                if PREINTERCEPT_HTML_EXTS.iter().any(|ext| low.ends_with(ext)) {
                    if let Some((stripped, _)) = seg.rsplit_once('.') {
                        let st_low = stripped.to_ascii_lowercase();
                        if PREINTERCEPT_BIN_EXTS
                            .iter()
                            .any(|ext| st_low.ends_with(ext))
                        {
                            return sanitize_filename(stripped);
                        }
                    }
                } else if seg.contains('.') && !low.starts_with('.') {
                    return sanitize_filename(seg);
                }
            }
        }
    }
    "capture_download".into()
}

// ---------------------------------------------------------------------------
// Pre-intercept exact-URL-path TTL bypass cache
// ---------------------------------------------------------------------------

fn preintercept_exact_key(url: &str) -> Option<String> {
    let parsed = Url::parse(url.trim()).ok()?;
    let host = parsed.host_str().map(normalize_host_dots)?;
    if host.is_empty() {
        return None;
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    let path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    Some(format!("url::{scheme}://{host}{path}"))
}

/// Temporarily bypass pre-intercept for `url`'s exact scheme + host + path (300s TTL).
/// Scoped strictly to the exact URL path so a negative verdict never poisons the whole CDN domain.
pub fn mark_preintercept_bypass(url: &str) {
    let Some(key) = preintercept_exact_key(url) else {
        return;
    };
    let expires_at = Instant::now() + PREINTERCEPT_BYPASS_TTL;
    let mut map = bypass_cache().lock();
    let now = Instant::now();
    map.retain(|_, exp| *exp > now);
    map.insert(key, expires_at);
}

/// Return true if pre-intercept is temporarily bypassed for `url`'s exact path.
pub fn is_preintercept_bypassed(url: &str) -> bool {
    let Some(key) = preintercept_exact_key(url) else {
        return false;
    };
    let mut map = bypass_cache().lock();
    let now = Instant::now();
    match map.get(&key).copied() {
        Some(exp) if now < exp => true,
        Some(_) => {
            map.remove(&key);
            false
        }
        None => false,
    }
}

/// Clear all pre-intercept bypass entries (useful on session reset / tests).
pub fn clear_preintercept_bypass_cache() {
    bypass_cache().lock().clear();
}

// ---------------------------------------------------------------------------
// Flow Assistant probe JSON sanitization
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowProbeState {
    Idle,
    AlreadyClicked,
    Clicked,
    CdpClick,
    InProgress,
    Countdown,
    HumanGate,
    Cooldown,
}

impl FlowProbeState {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "idle" | "no_button" => Some(Self::Idle),
            "already_clicked" => Some(Self::AlreadyClicked),
            "clicked" => Some(Self::Clicked),
            "cdp_click" => Some(Self::CdpClick),
            "in_progress" => Some(Self::InProgress),
            "countdown" => Some(Self::Countdown),
            "human_gate" => Some(Self::HumanGate),
            "cooldown" => Some(Self::Cooldown),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::AlreadyClicked => "already_clicked",
            Self::Clicked => "clicked",
            Self::CdpClick => "cdp_click",
            Self::InProgress => "in_progress",
            Self::Countdown => "countdown",
            Self::HumanGate => "human_gate",
            Self::Cooldown => "cooldown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedFlowProbe {
    pub state: FlowProbeState,
    pub reason: String,
    pub step: String,
    pub url: String,
    pub message: String,
    pub host_key: String,
    pub seconds: u32,
    pub wait_seconds: u64,
    pub x: i32,
    pub y: i32,
    pub coords_valid: bool,
}

fn sanitize_short_text(val: Option<&serde_json::Value>, max_chars: usize) -> String {
    let raw = match val.and_then(|v| v.as_str()) {
        Some(s) => s,
        None => return String::new(),
    };
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn parse_finite_i64(val: Option<&serde_json::Value>) -> Option<i64> {
    let v = val?;
    if v.is_boolean() || v.is_null() {
        return None;
    }
    if let Some(i) = v.as_i64() {
        return Some(i);
    }
    if let Some(u) = v.as_u64() {
        return i64::try_from(u).ok();
    }
    if let Some(f) = v.as_f64() {
        if !f.is_finite() {
            return None;
        }
        if f < (i64::MIN as f64) || f > (i64::MAX as f64) {
            return None;
        }
        return Some(f.trunc() as i64);
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if let Ok(i) = trimmed.parse::<i64>() {
            return Some(i);
        }
        if let Ok(f) = trimmed.parse::<f64>()
            && f.is_finite()
            && f >= (i64::MIN as f64)
            && f <= (i64::MAX as f64)
        {
            return Some(f.trunc() as i64);
        }
    }
    None
}

/// Defensively validate & clamp untrusted flow-assistant probe JSON from a browser page:
/// - Validates action/state against the strict allow-list
/// - Rejects `NaN`/`Infinity`/out-of-viewport click coordinates
/// - Pins `url` and `host_key` to trusted browser state
/// - Clamps `wait_seconds <= 30 * 86400` and countdown/gate timers
pub fn sanitize_flow_probe_result(
    raw: &serde_json::Value,
    trusted_url: &str,
    trusted_host_key: &str,
) -> Option<SanitizedFlowProbe> {
    sanitize_flow_probe_result_with_viewport(raw, trusted_url, trusted_host_key, (4096, 4096))
}

pub fn sanitize_flow_probe_result_with_viewport(
    raw: &serde_json::Value,
    trusted_url: &str,
    trusted_host_key: &str,
    viewport: (i32, i32),
) -> Option<SanitizedFlowProbe> {
    let obj = raw.as_object()?;
    let state_str = obj.get("state").and_then(|v| v.as_str())?;
    let state = FlowProbeState::parse(state_str)?;

    let reason = sanitize_short_text(obj.get("reason"), 160);
    let step = sanitize_short_text(obj.get("step"), 160);
    let message = sanitize_short_text(obj.get("message"), 220);

    let eff_trusted_url = trusted_url.trim();
    let raw_url = obj
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let page_url = if !eff_trusted_url.is_empty() {
        // Pin URL to trusted browser state unless raw_url is valid http(s), non-SSRF, and same family
        if validate_capture_target_url(eff_trusted_url, raw_url).is_ok()
            && same_host_family(raw_url, eff_trusted_url)
        {
            raw_url.to_string()
        } else {
            eff_trusted_url.to_string()
        }
    } else if Url::parse(raw_url)
        .map(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        .unwrap_or(false)
    {
        raw_url.to_string()
    } else {
        String::new()
    };

    let clean_trusted_hk = trusted_host_key.trim().to_ascii_lowercase();
    let derived_hk = if !clean_trusted_hk.is_empty() {
        clean_trusted_hk
    } else {
        host_key_from_url(eff_trusted_url).to_ascii_lowercase()
    };

    let mut out = SanitizedFlowProbe {
        state,
        reason,
        step,
        url: page_url,
        message,
        host_key: derived_hk.clone(),
        seconds: 0,
        wait_seconds: 1800,
        x: 0,
        y: 0,
        coords_valid: false,
    };

    match state {
        FlowProbeState::CdpClick => {
            let vw = viewport.0.max(1);
            let vh = viewport.1.max(1);
            if let (Some(rx), Some(ry)) = (
                parse_finite_i64(obj.get("x")),
                parse_finite_i64(obj.get("y")),
            ) && rx >= 0
                && ry >= 0
                && rx < (vw as i64)
                && ry < (vh as i64)
            {
                out.x = rx as i32;
                out.y = ry as i32;
                out.coords_valid = true;
            }
        }
        FlowProbeState::HumanGate => {
            let sec = parse_finite_i64(obj.get("seconds")).unwrap_or(0);
            out.seconds = sec.clamp(0, 600) as u32;
        }
        FlowProbeState::Countdown => {
            let sec = parse_finite_i64(obj.get("seconds")).unwrap_or(0);
            out.seconds = sec.clamp(0, 3600) as u32;
        }
        FlowProbeState::Cooldown => {
            let wait_s = parse_finite_i64(obj.get("wait_seconds")).unwrap_or(1800);
            out.wait_seconds = wait_s.clamp(1, MAX_CAPTURE_COOLDOWN_SECONDS as i64) as u64;
            if out.host_key.is_empty() {
                let raw_hk = obj
                    .get("host_key")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if valid_host_key_re().is_match(&raw_hk) {
                    out.host_key = raw_hk;
                }
            }
        }
        _ => {}
    }

    Some(out)
}

// ---------------------------------------------------------------------------
// Offscreen coordinates & capture root resolution (Snap confinement + 0o700)
// ---------------------------------------------------------------------------

/// Return offscreen window `(x, y)` coordinates safely beyond all monitors.
/// - Windows: queries Win32 `GetSystemMetrics(SM_XVIRTUALSCREEN=76)` / `GetSystemMetrics(SM_YVIRTUALSCREEN=77)`
///   minus `1800` (fallback `(-2400, -2400)`).
/// - Linux: returns `(-2400, -2400)`; note that Wayland/X11 compositors ignore negative window positions,
///   so hidden-first capture on Linux uses `--headless=new` with seamless promote-to-visible.
pub fn offscreen_window_xy() -> (i32, i32) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::GetSystemMetrics;
        let vx = unsafe { GetSystemMetrics(76) };
        let vy = unsafe { GetSystemMetrics(77) };
        (vx.saturating_sub(1800), vy.saturating_sub(1800))
    }
    #[cfg(not(windows))]
    {
        (-2400, -2400)
    }
}

/// Default capture root under `<data_home>/aether-dl/{chromium-capture|cdp-profile}` with `0o700` permissions.
pub fn default_chromium_capture_root() -> PathBuf {
    let sub = if cfg!(windows) {
        "cdp-profile"
    } else {
        "chromium-capture"
    };
    let root = app_data_dir().join(sub);
    ensure_private_capture_dirs(&root);
    root
}

fn ensure_private_capture_dirs(root: &Path) {
    for d in [
        root.to_path_buf(),
        root.join("profile"),
        root.join("staging"),
    ] {
        if fs::create_dir_all(&d).is_ok() {
            enforce_private_permissions(&d, true);
        }
    }
}

/// Extract a Linux Snap package name from a binary path if it resides under `/snap/...`.
pub fn detect_snap_name(browser_path: &Path) -> Option<String> {
    let mut cands = vec![browser_path.to_path_buf()];
    if let Ok(real) = fs::canonicalize(browser_path) {
        cands.push(real);
    }
    for cand in cands {
        let s = cand.to_string_lossy();
        if let Some(rest) = s.strip_prefix("/snap/bin/") {
            let name = rest.split('.').next().unwrap_or("").trim();
            if !name.is_empty() && !name.contains('/') {
                return Some(name.to_string());
            }
        }
        if let Some(rest) = s.strip_prefix("/snap/") {
            let first = rest.split('/').next().unwrap_or("").trim();
            if !first.is_empty() && first != "bin" {
                return Some(first.to_string());
            }
        }
    }
    None
}

/// Resolve the Chromium capture profile/staging root (`0o700` on Unix).
/// Handles Linux Snap confinement by using `~/snap/<name>/common/aether-dl/chromium-capture`
/// (or falling back to `~/AetherDL-capture` if unwritable).
pub fn resolve_chromium_capture_root(browser_path: Option<&Path>) -> PathBuf {
    let base_root = default_chromium_capture_root();
    resolve_chromium_capture_root_in(&base_root, browser_path, user_home_dir().as_deref())
}

pub(crate) fn resolve_chromium_capture_root_in(
    base_root: &Path,
    browser_path: Option<&Path>,
    home_dir: Option<&Path>,
) -> PathBuf {
    ensure_private_capture_dirs(base_root);
    #[cfg(target_os = "linux")]
    if let (Some(bpath), Some(home)) = (browser_path, home_dir)
        && let Some(snap_name) = detect_snap_name(bpath)
    {
        let snap_root = home
            .join("snap")
            .join(&snap_name)
            .join("common")
            .join("aether-dl")
            .join("chromium-capture");
        if fs::create_dir_all(&snap_root).is_ok() {
            enforce_private_permissions(&snap_root, true);
            let staging = snap_root.join("staging");
            let profile = snap_root.join("profile");
            if fs::create_dir_all(&staging).is_ok() && fs::create_dir_all(&profile).is_ok() {
                enforce_private_permissions(&staging, true);
                enforce_private_permissions(&profile, true);
                return snap_root;
            }
        }
        let fallback = home.join("AetherDL-capture");
        ensure_private_capture_dirs(&fallback);
        return fallback;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (browser_path, home_dir);
    base_root.to_path_buf()
}

pub fn user_home_dir() -> Option<PathBuf> {
    if let Ok(h) = env::var("HOME") {
        let p = PathBuf::from(h.trim());
        if p.is_absolute() {
            return Some(p);
        }
    }
    if let Ok(h) = env::var("USERPROFILE") {
        let p = PathBuf::from(h.trim());
        if p.is_absolute() {
            return Some(p);
        }
    }
    None
}

/// Collect the default capture root plus any active or existing Linux Snap/fallback capture roots.
pub fn collect_chromium_capture_roots(
    base_root: &Path,
    active_root: Option<&Path>,
) -> Vec<PathBuf> {
    let mut roots = vec![base_root.to_path_buf()];
    if let Some(act) = active_root
        && !roots.iter().any(|r| r == act)
    {
        roots.push(act.to_path_buf());
    }
    #[cfg(target_os = "linux")]
    if let Some(home) = user_home_dir() {
        let snap_dir = home.join("snap");
        if let Ok(entries) = fs::read_dir(&snap_dir) {
            for entry in entries.flatten() {
                let cand = entry
                    .path()
                    .join("common")
                    .join("aether-dl")
                    .join("chromium-capture");
                if let Ok(meta) = fs::symlink_metadata(&cand)
                    && meta.is_dir()
                    && !meta.file_type().is_symlink()
                    && !roots.contains(&cand)
                {
                    roots.push(cand);
                }
            }
        }
        let fallback = home.join("AetherDL-capture");
        if let Ok(meta) = fs::symlink_metadata(&fallback)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
            && !roots.contains(&fallback)
        {
            roots.push(fallback);
        }
    }
    roots
}

// ---------------------------------------------------------------------------
// Capture browser discovery (Linux native/Snap/Flatpak & Windows anti-hijack)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureBrowserKind {
    Native,
    Flatpak,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureBrowserSpec {
    pub id: String,
    pub name: String,
    pub short_name: String,
    pub kind: CaptureBrowserKind,
    pub available: bool,
    pub path: String,
    pub command: Vec<String>,
    pub flatpak_id: String,
    pub recommended: bool,
    pub active: bool,
    pub note: String,
}

impl CaptureBrowserSpec {
    pub fn to_option(&self) -> CaptureBrowserOption {
        CaptureBrowserOption {
            id: self.id.clone(),
            label: self.name.clone(),
            available: self.available,
            path: self.path.clone(),
            detail: self.note.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureBrowserDetection {
    pub browsers: Vec<CaptureBrowserSpec>,
    pub best_browser: String,
    pub active_browser: String,
    pub preferred: String,
}

struct BrowserDef {
    id: &'static str,
    full_name: &'static str,
    short_name: &'static str,
    #[cfg_attr(windows, allow(dead_code))]
    linux_bins: &'static [&'static str],
    flatpak_ids: &'static [&'static str],
}

const CAPTURE_BROWSER_DEFS: &[BrowserDef] = &[
    BrowserDef {
        id: "chrome",
        full_name: "Google Chrome",
        short_name: "Chrome",
        linux_bins: &["google-chrome-stable", "google-chrome"],
        flatpak_ids: &["com.google.Chrome"],
    },
    BrowserDef {
        id: "chromium",
        full_name: "Chromium",
        short_name: "Chromium",
        linux_bins: &["chromium", "chromium-browser"],
        flatpak_ids: &[
            "org.chromium.Chromium",
            "io.github.ungoogled_software.ungoogled_chromium",
        ],
    },
    BrowserDef {
        id: "brave",
        full_name: "Brave Browser",
        short_name: "Brave",
        linux_bins: &["brave-browser", "brave"],
        flatpak_ids: &["com.brave.Browser"],
    },
    BrowserDef {
        id: "vivaldi",
        full_name: "Vivaldi",
        short_name: "Vivaldi",
        linux_bins: &["vivaldi-stable", "vivaldi"],
        flatpak_ids: &["com.vivaldi.Vivaldi"],
    },
    BrowserDef {
        id: "edge",
        full_name: "Microsoft Edge",
        short_name: "Edge",
        linux_bins: &["microsoft-edge-stable", "microsoft-edge"],
        flatpak_ids: &["com.microsoft.Edge"],
    },
    BrowserDef {
        id: "opera",
        full_name: "Opera",
        short_name: "Opera",
        linux_bins: &["opera"],
        flatpak_ids: &["com.opera.Opera"],
    },
];

/// Search explicit non-empty, non-`.` absolute PATH entries for `.exe` binaries only (no CWD hijacking).
pub fn find_exe_on_windows_path_str(
    exe_names: &[&str],
    raw_path: &str,
    exclude_subpath: &str,
) -> Option<PathBuf> {
    if raw_path.is_empty() {
        return None;
    }
    let norm_names: Vec<String> = exe_names
        .iter()
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .map(|n| {
            if n.to_ascii_lowercase().ends_with(".exe") {
                (*n).to_string()
            } else {
                format!("{n}.exe")
            }
        })
        .collect();
    if norm_names.is_empty() {
        return None;
    }
    let sep = if raw_path.contains(';') { ';' } else { ':' };
    for entry in raw_path.split(sep) {
        let cleaned = entry.trim().trim_matches('"');
        if cleaned.is_empty() || matches!(cleaned, "." | "./" | ".\\") {
            continue;
        }
        let dir_p = Path::new(cleaned);
        let is_win_abs = cleaned.len() >= 3
            && cleaned.as_bytes()[0].is_ascii_alphabetic()
            && cleaned.as_bytes()[1] == b':'
            && matches!(cleaned.as_bytes()[2], b'\\' | b'/');
        if !dir_p.is_absolute() && !is_win_abs {
            continue;
        }
        for ename in &norm_names {
            let cand = dir_p.join(ename);
            if cand.is_file() {
                if !exclude_subpath.is_empty() {
                    let low = cand.to_string_lossy().to_ascii_lowercase();
                    let ex_bs = format!("\\{exclude_subpath}\\");
                    let ex_fs = format!("/{exclude_subpath}/");
                    if low.contains(&ex_bs) || low.contains(&ex_fs) {
                        continue;
                    }
                }
                return Some(cand);
            }
        }
    }
    None
}

fn parse_version_tuple(name: &str) -> Vec<u64> {
    name.split('.')
        .map(|seg| seg.parse::<u64>().unwrap_or(0))
        .collect()
}

/// Discover a Windows Chromium browser binary checking standard install roots BEFORE `PATH`,
/// preferring direct `opera.exe` (including versioned subdirs) over `launcher.exe`.
pub fn find_windows_browser_binary_in(
    browser_id: &str,
    pf: &Path,
    pf86: &Path,
    local_app: &Path,
    raw_path: &str,
) -> Option<PathBuf> {
    let mut roots: Vec<&Path> = Vec::new();
    for r in [pf, pf86, local_app] {
        if !r.as_os_str().is_empty() && !roots.contains(&r) {
            roots.push(r);
        }
    }
    match browser_id {
        "chrome" => {
            for r in &roots {
                let cp = r
                    .join("Google")
                    .join("Chrome")
                    .join("Application")
                    .join("chrome.exe");
                if cp.is_file() {
                    return Some(cp);
                }
            }
            find_exe_on_windows_path_str(&["chrome.exe"], raw_path, "chromium")
        }
        "chromium" => {
            for r in &roots {
                let cp = r.join("Chromium").join("Application").join("chrome.exe");
                if cp.is_file() {
                    return Some(cp);
                }
            }
            find_exe_on_windows_path_str(&["chromium.exe"], raw_path, "")
        }
        "brave" => {
            for r in &roots {
                let cp = r
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("Application")
                    .join("brave.exe");
                if cp.is_file() {
                    return Some(cp);
                }
            }
            find_exe_on_windows_path_str(&["brave.exe"], raw_path, "")
        }
        "vivaldi" => {
            let mut v_roots = Vec::new();
            for r in [local_app, pf, pf86] {
                if !r.as_os_str().is_empty() && !v_roots.contains(&r) {
                    v_roots.push(r);
                }
            }
            for r in &v_roots {
                let cp = r.join("Vivaldi").join("Application").join("vivaldi.exe");
                if cp.is_file() {
                    return Some(cp);
                }
            }
            find_exe_on_windows_path_str(&["vivaldi.exe"], raw_path, "")
        }
        "edge" => {
            let mut e_roots = Vec::new();
            for r in [pf86, pf, local_app] {
                if !r.as_os_str().is_empty() && !e_roots.contains(&r) {
                    e_roots.push(r);
                }
            }
            for r in &e_roots {
                let cp = r
                    .join("Microsoft")
                    .join("Edge")
                    .join("Application")
                    .join("msedge.exe");
                if cp.is_file() {
                    return Some(cp);
                }
            }
            find_exe_on_windows_path_str(&["msedge.exe"], raw_path, "")
        }
        "opera" => {
            // Prefer direct `opera.exe` (and `<OperaDir>/<version>/opera.exe`) over `launcher.exe`
            // because `launcher.exe` spawns a detached child and immediately exits.
            let mut opera_dirs: Vec<PathBuf> = Vec::new();
            if !local_app.as_os_str().is_empty() {
                opera_dirs.push(local_app.join("Programs").join("Opera"));
                opera_dirs.push(local_app.join("Programs").join("Opera GX"));
            }
            for r in &roots {
                opera_dirs.push(r.join("Opera"));
                opera_dirs.push(r.join("Opera GX"));
            }
            for odir in &opera_dirs {
                let direct = odir.join("opera.exe");
                if direct.is_file() {
                    return Some(direct);
                }
                if let Ok(entries) = fs::read_dir(odir) {
                    let mut ver_bins: Vec<(Vec<u64>, PathBuf)> = entries
                        .flatten()
                        .filter_map(|e| {
                            let p = e.path();
                            if p.is_dir() {
                                let exe = p.join("opera.exe");
                                if exe.is_file() {
                                    let ver = parse_version_tuple(&e.file_name().to_string_lossy());
                                    return Some((ver, exe));
                                }
                            }
                            None
                        })
                        .collect();
                    ver_bins.sort_by(|a, b| b.0.cmp(&a.0));
                    if let Some((_, best)) = ver_bins.into_iter().next() {
                        return Some(best);
                    }
                }
            }
            for odir in &opera_dirs {
                let launcher = odir.join("launcher.exe");
                if launcher.is_file() {
                    return Some(launcher);
                }
            }
            find_exe_on_windows_path_str(&["opera.exe"], raw_path, "")
        }
        _ => None,
    }
}

/// Discover a Linux Chromium browser binary across `PATH`, `/usr/bin`, `/usr/local/bin`, `/snap/bin`, `/opt/...`.
pub fn find_linux_browser_binary_in(
    names: &[&str],
    path_dirs: &[PathBuf],
    extra_dirs: &[PathBuf],
) -> Option<PathBuf> {
    for dir in path_dirs.iter().chain(extra_dirs.iter()) {
        for name in names {
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

/// Discover an installed Flatpak Chromium browser app ID under the supplied Flatpak app roots.
pub fn find_flatpak_app_in(app_ids: &[&str], flatpak_roots: &[PathBuf]) -> Option<String> {
    for app_id in app_ids {
        for root in flatpak_roots {
            if root.join(app_id).join("current").exists() {
                return Some((*app_id).to_string());
            }
        }
    }
    None
}

fn find_browser_binary_system(def: &BrowserDef) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let pf = PathBuf::from(
            env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string()),
        );
        let pf86 = PathBuf::from(
            env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string()),
        );
        let local_app = PathBuf::from(env::var("LOCALAPPDATA").unwrap_or_else(|_| {
            user_home_dir()
                .map(|h| {
                    h.join("AppData")
                        .join("Local")
                        .to_string_lossy()
                        .into_owned()
                })
                .unwrap_or_default()
        }));
        let raw_path = env::var("PATH").unwrap_or_default();
        find_windows_browser_binary_in(def.id, &pf, &pf86, &local_app, &raw_path)
    }
    #[cfg(not(windows))]
    {
        let mut path_dirs: Vec<PathBuf> = Vec::new();
        if let Ok(path_env) = env::var("PATH") {
            for dir in env::split_paths(&path_env) {
                if dir.is_absolute() && !path_dirs.contains(&dir) {
                    path_dirs.push(dir);
                }
            }
        }
        let extra_dirs = vec![
            PathBuf::from("/usr/bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/snap/bin"),
            PathBuf::from("/opt/google/chrome"),
            PathBuf::from("/opt/brave.com/brave"),
            PathBuf::from("/opt/vivaldi"),
            PathBuf::from("/opt/microsoft/msedge"),
        ];
        find_linux_browser_binary_in(def.linux_bins, &path_dirs, &extra_dirs)
    }
}

fn find_flatpak_app_system(app_ids: &[&str]) -> Option<String> {
    #[cfg(windows)]
    {
        let _ = app_ids;
        None
    }
    #[cfg(not(windows))]
    {
        // Only check Flatpak apps when `flatpak` binary is present
        let has_flatpak = env::var_os("PATH")
            .map(|p| {
                env::split_paths(&p)
                    .any(|d| d.is_absolute() && is_executable_file(&d.join("flatpak")))
            })
            .unwrap_or(false)
            || is_executable_file(Path::new("/usr/bin/flatpak"));
        if !has_flatpak {
            return None;
        }
        let mut roots = vec![PathBuf::from("/var/lib/flatpak/app")];
        if let Some(home) = user_home_dir() {
            roots.push(
                home.join(".local")
                    .join("share")
                    .join("flatpak")
                    .join("app"),
            );
        }
        find_flatpak_app_in(app_ids, &roots)
    }
}

/// Detect all supported Chromium-based capture browsers across Linux (native/Snap/Flatpak) and Windows.
pub fn detect_capture_browsers(preferred: &str) -> CaptureBrowserDetection {
    let mut pref = preferred.trim().to_ascii_lowercase();
    if !VALID_CAPTURE_BROWSERS.contains(&pref.as_str()) {
        pref = "auto".into();
    }

    let mut specs = Vec::with_capacity(CAPTURE_BROWSER_DEFS.len());
    for def in CAPTURE_BROWSER_DEFS {
        if let Some(bin_path) = find_browser_binary_system(def) {
            let p_str = bin_path.to_string_lossy().into_owned();
            specs.push(CaptureBrowserSpec {
                id: def.id.into(),
                name: def.full_name.into(),
                short_name: def.short_name.into(),
                kind: CaptureBrowserKind::Native,
                available: true,
                path: p_str.clone(),
                command: vec![p_str.clone()],
                flatpak_id: String::new(),
                recommended: false,
                active: false,
                note: format!(
                    "System {} ({p_str}) • Full Cloudflare Turnstile support",
                    def.short_name
                ),
            });
        } else if let Some(fp_id) = find_flatpak_app_system(def.flatpak_ids) {
            specs.push(CaptureBrowserSpec {
                id: def.id.into(),
                name: format!("{} (Flatpak)", def.full_name),
                short_name: def.short_name.into(),
                kind: CaptureBrowserKind::Flatpak,
                available: true,
                path: format!("flatpak:{fp_id}"),
                command: vec!["flatpak".into(), "run".into(), fp_id.clone()],
                flatpak_id: fp_id.clone(),
                recommended: false,
                active: false,
                note: format!(
                    "Flatpak {} ({fp_id}) • Full Cloudflare Turnstile support",
                    def.short_name
                ),
            });
        } else {
            specs.push(CaptureBrowserSpec {
                id: def.id.into(),
                name: def.full_name.into(),
                short_name: def.short_name.into(),
                kind: CaptureBrowserKind::None,
                available: false,
                path: String::new(),
                command: Vec::new(),
                flatpak_id: String::new(),
                recommended: false,
                active: false,
                note: format!("{} not installed on this system", def.full_name),
            });
        }
    }

    let best_browser = specs
        .iter()
        .find(|s| s.available)
        .map(|s| s.id.clone())
        .unwrap_or_default();
    let active_browser = if pref != "auto" && specs.iter().any(|s| s.available && s.id == pref) {
        pref.clone()
    } else {
        best_browser.clone()
    };

    for s in &mut specs {
        s.recommended = !best_browser.is_empty() && s.id == best_browser;
        s.active = !active_browser.is_empty() && s.id == active_browser;
    }

    CaptureBrowserDetection {
        browsers: specs,
        best_browser,
        active_browser,
        preferred: pref,
    }
}

/// Pick the best available capture browser honoring `preferred` (or `"auto"` priority order).
pub fn pick_capture_browser(preferred: &str) -> Option<CaptureBrowserSpec> {
    let det = detect_capture_browsers(preferred);
    if det.active_browser.is_empty() {
        return None;
    }
    det.browsers
        .into_iter()
        .find(|b| b.available && b.id == det.active_browser)
}

// ---------------------------------------------------------------------------
// CDP Launch Args, Fetch Params, UA Override & Header Builders
// ---------------------------------------------------------------------------

/// Validate that no Chromium launch argument contains disallowed NUL/CR/LF control bytes.
pub fn validate_chromium_launch_args(args: &[String]) -> Result<(), CaptureError> {
    for arg in args {
        if arg.contains(['\0', '\r', '\n']) {
            return Err(CaptureError::Launch(
                "Chromium launch argument contains disallowed NUL/CR/LF character".into(),
            ));
        }
    }
    Ok(())
}

fn socks_host_resolver_rule(proxy_server_arg: &str, target_is_loopback: bool) -> Option<String> {
    let trimmed = proxy_server_arg.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "socks5" | "socks5h" | "socks4" | "socks4a" | "socks"
    ) {
        return None;
    }
    let raw_host = parsed.host_str()?;
    let clean_host = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if clean_host.is_empty()
        || clean_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ',' | ';'))
    {
        return None;
    }
    let mut excludes = vec![clean_host.to_string()];
    if target_is_loopback {
        for lb in ["localhost", "127.0.0.1", "::1"] {
            if !excludes.iter().any(|e| e.eq_ignore_ascii_case(lb)) {
                excludes.push(lb.to_string());
            }
        }
    }
    let mut rule = String::from("MAP * ~NOTFOUND");
    for ex in excludes {
        rule.push_str(" , EXCLUDE ");
        rule.push_str(&ex);
    }
    Some(rule)
}

fn normalize_chromium_proxy_arg(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("socks5h://")
        .or_else(|| trimmed.strip_prefix("SOCKS5H://"))
    {
        return format!("socks5://{rest}");
    }
    if let Some(rest) = trimmed
        .strip_prefix("socks4a://")
        .or_else(|| trimmed.strip_prefix("SOCKS4A://"))
    {
        return format!("socks4://{rest}");
    }
    trimmed.to_string()
}

/// Build hardened Chromium/Edge CLI launch flags matching v1.8.14, gating loopback proxy bypass
/// strictly on `target_is_loopback`, preventing SOCKS5/SOCKS4 real-IP DNS leaks via
/// `--host-resolver-rules`, and rejecting NUL/CR/LF bytes in launch arguments.
#[allow(clippy::too_many_arguments)]
pub fn build_chromium_launch_args(
    launch_profile: &Path,
    cdp_port: u16,
    proxy_server_arg: &str,
    target_is_loopback: bool,
    hidden: bool,
    headless: bool,
    offscreen_xy: Option<(i32, i32)>,
    extra_args: &[String],
) -> Result<Vec<String>, CaptureError> {
    let mut args = vec![
        format!("--user-data-dir={}", launch_profile.to_string_lossy()),
        format!("--remote-debugging-port={cdp_port}"),
        "--remote-debugging-address=127.0.0.1".into(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--no-service-autorun".into(),
        "--password-store=basic".into(),
        "--hide-crash-restore-bubble".into(),
        "--disable-session-crashed-bubble".into(),
        "--disable-background-timer-throttling".into(),
        "--disable-backgrounding-occluded-windows".into(),
        "--disable-renderer-backgrounding".into(),
        "--disable-features=CalculateNativeWinOcclusion,IntensiveWakeUpThrottling,Translate,msEdgeSidebarV2,msEdgeWelcomePage,msImplicitSignin".into(),
        "--window-size=1040,760".into(),
    ];
    let trimmed_proxy = proxy_server_arg.trim();
    if !trimmed_proxy.is_empty() {
        let norm_proxy = normalize_chromium_proxy_arg(trimmed_proxy);
        args.push(format!("--proxy-server={norm_proxy}"));
        if target_is_loopback {
            args.push("--proxy-bypass-list=localhost;127.0.0.1;[::1]".into());
        } else {
            args.push("--proxy-bypass-list=<-loopback>".into());
        }
        if let Some(resolver_rule) = socks_host_resolver_rule(trimmed_proxy, target_is_loopback) {
            args.push(format!("--host-resolver-rules={resolver_rule}"));
        }
    }
    args.extend(extra_args.iter().cloned());
    if headless {
        args.push("--headless=new".into());
        args.push("about:blank".into());
    } else {
        if hidden {
            let (ox, oy) = offscreen_xy.unwrap_or_else(offscreen_window_xy);
            args.push(format!("--window-position={ox},{oy}"));
        }
        args.push("--app=about:blank".into());
    }
    validate_chromium_launch_args(&args)?;
    Ok(args)
}

/// Build CDP `Fetch.enable` parameters for Document + Other Request/Response, Ping Request,
/// and resource-type-agnostic internal/metadata/non-HTTP subresource SSRF interception.
pub fn build_cdp_fetch_enable_params(handle_auth: bool) -> serde_json::Value {
    let mut patterns = vec![
        serde_json::json!({"urlPattern": "*", "resourceType": "Document", "requestStage": "Request"}),
        serde_json::json!({"urlPattern": "*", "resourceType": "Document", "requestStage": "Response"}),
        serde_json::json!({"urlPattern": "*", "resourceType": "Other", "requestStage": "Request"}),
        serde_json::json!({"urlPattern": "*", "resourceType": "Other", "requestStage": "Response"}),
        serde_json::json!({"urlPattern": "*", "resourceType": "Ping", "requestStage": "Request"}),
    ];

    const STATIC_SSRF_PATTERNS: &[&str] = &[
        "*://127.*/*",
        "*://localhost/*",
        "*://localhost:*/*",
        "*://localhost.*/*",
        "*://*.localhost/*",
        "*://*.localhost:*/*",
        "*://*.localhost.*/*",
        "*://localhost.localdomain/*",
        "*://localhost.localdomain:*/*",
        "*://localhost.localdomain.*/*",
        "*://localhost4/*",
        "*://localhost4:*/*",
        "*://localhost4.*/*",
        "*://*.localhost4/*",
        "*://*.localhost4:*/*",
        "*://*.localhost4.*/*",
        "*://localhost4.localdomain4/*",
        "*://localhost4.localdomain4:*/*",
        "*://localhost4.localdomain4.*/*",
        "*://localhost6/*",
        "*://localhost6:*/*",
        "*://localhost6.*/*",
        "*://*.localhost6/*",
        "*://*.localhost6:*/*",
        "*://*.localhost6.*/*",
        "*://localhost6.localdomain6/*",
        "*://localhost6.localdomain6:*/*",
        "*://localhost6.localdomain6.*/*",
        "*://ip6-localhost/*",
        "*://ip6-localhost:*/*",
        "*://ip6-localhost.*/*",
        "*://*.ip6-localhost/*",
        "*://*.ip6-localhost:*/*",
        "*://*.ip6-localhost.*/*",
        "*://ip6-loopback/*",
        "*://ip6-loopback:*/*",
        "*://ip6-loopback.*/*",
        "*://*.ip6-loopback/*",
        "*://*.ip6-loopback:*/*",
        "*://*.ip6-loopback.*/*",
        "*://*.local/*",
        "*://*.local:*/*",
        "*://*.local.*/*",
        "*://*.internal/*",
        "*://*.internal:*/*",
        "*://*.internal.*/*",
        "*://[::1]/*",
        "*://[::1]:*/*",
        "*://[::*/*",
        "*://[0:*/*",
        "*://[fc*/*",
        "*://[fd*/*",
        "*://[fe*/*",
        "*://[ff*/*",
        "*://[64:ff9b:*/*",
        "*://[2002:*/*",
        "*://[2001::*/*",
        "*://[2001:0:*/*",
        "*://[2001:1*/*",
        "*://[2001:2*/*",
        "*://[2001:db8:*/*",
        "*://[3fff:*/*",
        "*://[100::*/*",
        "*://169.254.*/*",
        "*://10.*/*",
        "*://100.*/*",
        "*://192.168.*/*",
        "*://172.*/*",
        "*://0.*/*",
        "*://198.18.*/*",
        "*://198.19.*/*",
        "*://192.0.2.*/*",
        "*://198.51.100.*/*",
        "*://203.0.113.*/*",
        "*://metadata/*",
        "*://metadata:*/*",
        "*://metadata.*/*",
        "*://metadata.goog/*",
        "*://metadata.goog:*/*",
        "*://metadata.goog.*/*",
        "*://*.metadata.goog/*",
        "*://*.metadata.goog:*/*",
        "*://*.metadata.goog.*/*",
        "*://metadata.google.internal/*",
        "*://metadata.google.internal:*/*",
        "*://metadata.google.internal.*/*",
        "file://*",
    ];

    for pat in STATIC_SSRF_PATTERNS {
        patterns.push(serde_json::json!({"urlPattern": pat, "requestStage": "Request"}));
    }
    // Multicast (224.0.0.0/4) and reserved/broadcast (240.0.0.0/4) IPv4 space
    for first_octet in 224u8..=255u8 {
        patterns.push(serde_json::json!({
            "urlPattern": format!("*://{first_octet}.*/*"),
            "requestStage": "Request"
        }));
    }

    let mut map = serde_json::Map::new();
    map.insert("patterns".into(), serde_json::Value::Array(patterns));
    if handle_auth {
        map.insert("handleAuthRequests".into(), serde_json::Value::Bool(true));
    }
    serde_json::Value::Object(map)
}

/// Return `(clean_ua, userAgentMetadata)` stripping `HeadlessChrome` for `Emulation.setUserAgentOverride`.
pub fn build_headless_ua_override(raw_ua: &str) -> (String, serde_json::Value) {
    let src = if raw_ua.trim().is_empty() {
        DEFAULT_CAPTURE_USER_AGENT
    } else {
        raw_ua
    };
    let clean_ua = src.replace("HeadlessChrome/", "Chrome/");

    static CHROME_RE: OnceLock<Regex> = OnceLock::new();
    static EDGE_RE: OnceLock<Regex> = OnceLock::new();
    static OPERA_RE: OnceLock<Regex> = OnceLock::new();

    let chrome_re = CHROME_RE.get_or_init(|| Regex::new(r"Chrome/(\d+)\.(\d+\.\d+\.\d+)").unwrap());
    let edge_re = EDGE_RE.get_or_init(|| Regex::new(r"Edg/(\d+)\.(\d+\.\d+\.\d+)").unwrap());
    let opera_re = OPERA_RE.get_or_init(|| Regex::new(r"OPR/(\d+)\.(\d+\.\d+\.\d+)").unwrap());

    let (maj_v, full_v) = chrome_re
        .captures(&clean_ua)
        .map(|c| {
            let maj = c.get(1).map(|m| m.as_str()).unwrap_or("131");
            let rest = c.get(2).map(|m| m.as_str()).unwrap_or("0.0.0");
            (maj.to_string(), format!("{maj}.{rest}"))
        })
        .unwrap_or_else(|| ("131".into(), "131.0.0.0".into()));

    let (primary_brand, b_maj, b_full) = if let Some(c) = edge_re.captures(&clean_ua) {
        let m = c.get(1).map(|x| x.as_str()).unwrap_or(&maj_v);
        let r = c.get(2).map(|x| x.as_str()).unwrap_or("0.0.0");
        ("Microsoft Edge", m.to_string(), format!("{m}.{r}"))
    } else if let Some(c) = opera_re.captures(&clean_ua) {
        let m = c.get(1).map(|x| x.as_str()).unwrap_or(&maj_v);
        let r = c.get(2).map(|x| x.as_str()).unwrap_or("0.0.0");
        ("Opera", m.to_string(), format!("{m}.{r}"))
    } else if clean_ua.contains("Brave") {
        ("Brave", maj_v.clone(), full_v.clone())
    } else {
        ("Google Chrome", maj_v.clone(), full_v.clone())
    };

    let plat = if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    };
    let plat_ver = if plat == "Linux" { "6.0.0" } else { "10.0.0" };
    let arch = if matches!(std::env::consts::ARCH, "aarch64" | "arm") {
        "arm64"
    } else {
        "x86"
    };

    let meta = serde_json::json!({
        "brands": [
            {"brand": primary_brand, "version": b_maj},
            {"brand": "Chromium", "version": maj_v},
            {"brand": "Not_A Brand", "version": "24"},
        ],
        "fullVersionList": [
            {"brand": primary_brand, "version": b_full},
            {"brand": "Chromium", "version": full_v},
            {"brand": "Not_A Brand", "version": "24.0.0.0"},
        ],
        "fullVersion": full_v,
        "platform": plat,
        "platformVersion": plat_ver,
        "architecture": arch,
        "model": "",
        "mobile": false,
        "bitness": "64",
    });
    (clean_ua, meta)
}

const DEFAULT_ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";
const ACCEPT_LANGUAGE_MAX_ENTRIES: usize = 10;
const ACCEPT_LANGUAGE_MAX_LEN: usize = 160;
const ACCEPT_LANGUAGE_MAX_TAG_LEN: usize = 35;
const ACCEPT_LANGUAGE_MAX_RAW_LEN: usize = 512;

fn try_format_accept_language(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let clean = raw.trim();
    if clean.is_empty() || clean.len() > ACCEPT_LANGUAGE_MAX_RAW_LEN {
        return None;
    }

    static TAG_RE: OnceLock<Regex> = OnceLock::new();
    static Q_RE: OnceLock<Regex> = OnceLock::new();
    let tag_re =
        TAG_RE.get_or_init(|| Regex::new(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$").unwrap());
    let q_re = Q_RE.get_or_init(|| Regex::new(r"^(?:0(?:\.\d{1,3})?|1(?:\.0{1,3})?)$").unwrap());

    let is_valid_tag = |tag: &str| -> bool {
        tag == "*" || (tag.len() <= ACCEPT_LANGUAGE_MAX_TAG_LEN && tag_re.is_match(tag))
    };

    if clean.contains(';') {
        let mut out: Vec<String> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        let mut total_len: usize = 0;

        for entry in clean.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (tag, q_opt) = if entry.contains(';') {
                let mut segs = entry.split(';');
                let raw_tag = segs.next().unwrap_or("").trim();
                let raw_param = segs.next().unwrap_or("").trim();
                // Reject extra parameters after `;q=<weight>` (e.g. `en-US;q=0.9;extra=1`).
                if segs.next().is_some() || raw_tag.is_empty() || raw_param.is_empty() {
                    continue;
                }
                let mut kv = raw_param.split('=');
                let key = kv.next().unwrap_or("").trim();
                let val = kv.next().unwrap_or("").trim();
                if kv.next().is_some() || !key.eq_ignore_ascii_case("q") || !q_re.is_match(val) {
                    continue;
                }
                (raw_tag, Some(val))
            } else {
                (entry, None)
            };

            if !is_valid_tag(tag) {
                continue;
            }
            let low = tag.to_ascii_lowercase();
            if seen.contains(&low) {
                continue;
            }
            let formatted = match q_opt {
                Some(q) => format!("{tag};q={q}"),
                None => tag.to_string(),
            };
            let added_len = if out.is_empty() {
                formatted.len()
            } else {
                formatted.len() + 1
            };
            if out.len() >= ACCEPT_LANGUAGE_MAX_ENTRIES
                || total_len + added_len > ACCEPT_LANGUAGE_MAX_LEN
            {
                break;
            }
            seen.push(low);
            total_len += added_len;
            out.push(formatted);
        }

        if out.is_empty() {
            None
        } else {
            Some(out.join(","))
        }
    } else {
        let mut parts: Vec<String> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for tok in clean.split([',', ':']) {
            let t = tok
                .trim()
                .split('.')
                .next()
                .unwrap_or("")
                .split('@')
                .next()
                .unwrap_or("")
                .replace('_', "-");
            if t.is_empty() || t.eq_ignore_ascii_case("C") || t.eq_ignore_ascii_case("POSIX") {
                continue;
            }
            if !is_valid_tag(&t) {
                continue;
            }
            let low = t.to_ascii_lowercase();
            if !seen.contains(&low) {
                seen.push(low);
                parts.push(t.clone());
            }
            if let Some((base, _)) = t.split_once('-') {
                let blow = base.to_ascii_lowercase();
                if !seen.contains(&blow) && is_valid_tag(base) {
                    seen.push(blow);
                    parts.push(base.to_string());
                }
            }
            if parts.len() >= 4 {
                break;
            }
        }
        if parts.is_empty() {
            return None;
        }
        let mut out: Vec<String> = Vec::new();
        let mut total_len: usize = 0;
        for (idx, tag) in parts.iter().enumerate() {
            let formatted = if idx == 0 {
                tag.clone()
            } else {
                let q = (10usize.saturating_sub(idx)).max(1);
                format!("{tag};q=0.{q}")
            };
            let added_len = if out.is_empty() {
                formatted.len()
            } else {
                formatted.len() + 1
            };
            if out.len() >= ACCEPT_LANGUAGE_MAX_ENTRIES
                || total_len + added_len > ACCEPT_LANGUAGE_MAX_LEN
            {
                break;
            }
            total_len += added_len;
            out.push(formatted);
        }
        if out.is_empty() {
            None
        } else {
            Some(out.join(","))
        }
    }
}

/// Format a browser `navigator.languages` / OS locale string into a Chrome-style `Accept-Language` header.
/// Validates every language tag and optional `;q=` weight, rejecting control characters, malformed
/// parameters, and oversized inputs; falls back to `"en-US,en;q=0.9"` when zero valid entries remain.
pub fn format_accept_language(raw: &str) -> String {
    try_format_accept_language(raw).unwrap_or_else(|| DEFAULT_ACCEPT_LANGUAGE.into())
}

pub fn default_accept_language() -> String {
    for k in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
        if let Ok(val) = env::var(k)
            && let Some(fmt) = try_format_accept_language(&val)
        {
            return fmt;
        }
    }
    DEFAULT_ACCEPT_LANGUAGE.into()
}

fn sanitize_referer_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(mut parsed) = Url::parse(trimmed) {
        if matches!(parsed.scheme(), "http" | "https") {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_fragment(None);
            return parsed.to_string();
        }
        return String::new();
    }
    trimmed.split('#').next().unwrap_or("").trim().to_string()
}

/// Build sanitized Chromium-coherent headers for native HTTP handoff, enforcing
/// HTTPS → HTTP `Referer` downgrade suppression against `target_url` and honoring
/// Chromium's omitted `Referer` (e.g. `Referrer-Policy: no-referrer`) when request headers
/// were captured directly from Chromium.
pub fn build_capture_request_headers_for_target(
    req_headers: &HashMap<String, String>,
    ua: &str,
    referer: &str,
    target_url: &str,
    cookie_hdr: &str,
    fallback_accept_language: &str,
) -> HashMap<String, String> {
    let target_is_http = target_url
        .trim()
        .to_ascii_lowercase()
        .starts_with("http://");
    let has_captured_headers = !req_headers.is_empty();
    let mut extra = HashMap::new();
    let base_ua = if ua.trim().is_empty() {
        DEFAULT_CAPTURE_USER_AGENT
    } else {
        ua
    };
    extra.insert(
        "User-Agent".into(),
        base_ua.replace("HeadlessChrome/", "Chrome/"),
    );

    // Only use fallback `referer` when Chromium didn't supply request headers at all (e.g.
    // `downloadWillBegin` without cached request headers). Strip userinfo & `#fragment` from
    // fallback URLs per RFC 9110 §10.1.3, and never downgrade an `https://` Referer onto a
    // plaintext `http://` target URL!
    let mut eff_referer = if has_captured_headers {
        String::new()
    } else {
        sanitize_referer_url(referer)
    };

    for (k, v) in req_headers {
        let kl = k.trim().to_ascii_lowercase();
        let sv = v.trim();
        if sv.is_empty() {
            continue;
        }
        match kl.as_str() {
            "referer" => eff_referer = sv.to_string(),
            "user-agent" => {
                extra.insert(
                    "User-Agent".into(),
                    sv.replace("HeadlessChrome/", "Chrome/"),
                );
            }
            "accept" => {
                extra.insert("Accept".into(), sv.to_string());
            }
            "accept-language" => {
                extra.insert("Accept-Language".into(), sv.to_string());
            }
            "sec-fetch-site" => {
                extra.insert("Sec-Fetch-Site".into(), sv.to_string());
            }
            "sec-ch-ua" => {
                extra.insert(
                    "Sec-CH-UA".into(),
                    sv.replace("HeadlessChrome", "Google Chrome"),
                );
            }
            "sec-ch-ua-mobile" => {
                extra.insert("Sec-CH-UA-Mobile".into(), sv.to_string());
            }
            "sec-ch-ua-platform" => {
                extra.insert("Sec-CH-UA-Platform".into(), sv.to_string());
            }
            _ => {}
        }
    }

    if !extra.contains_key("Accept-Language") {
        let lang = if !fallback_accept_language.trim().is_empty() {
            fallback_accept_language.trim().to_string()
        } else {
            default_accept_language()
        };
        extra.insert("Accept-Language".into(), lang);
    }
    if target_is_http && eff_referer.to_ascii_lowercase().starts_with("https://") {
        eff_referer.clear();
    }
    if !eff_referer.is_empty() {
        extra.insert("Referer".into(), eff_referer);
    }
    if !cookie_hdr.trim().is_empty() {
        extra.insert("Cookie".into(), cookie_hdr.trim().to_string());
    }
    extra
}

/// Build sanitized Chromium-coherent headers for native HTTP handoff.
pub fn build_capture_request_headers(
    req_headers: &HashMap<String, String>,
    ua: &str,
    referer: &str,
    cookie_hdr: &str,
    fallback_accept_language: &str,
) -> HashMap<String, String> {
    build_capture_request_headers_for_target(
        req_headers,
        ua,
        referer,
        "",
        cookie_hdr,
        fallback_accept_language,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn host_family_anti_spoofing_blocks_cross_tld_and_substrings() {
        // Legitimate same-site and explicit alias families
        assert!(same_host_family(
            "https://dl1.1fichier.com/abc",
            "https://1fichier.com/?abc"
        ));
        assert!(same_host_family(
            "https://rg.to/file/123",
            "https://rapidgator.net/file/123"
        ));
        assert!(same_host_family(
            "https://dropbox.com/s/1",
            "https://dl.dropboxusercontent.com/s/1"
        ));
        assert!(same_host_family(
            "https://bunkr.si/f/1",
            "https://cdn.bunkrr.su/f/1"
        ));
        assert!(same_host_family(
            "https://katfile.com/1",
            "https://s2.katfile.cloud/1"
        ));

        // Anti-spoofing: explicit alias domains MUST NOT match unrelated TLDs
        assert!(!same_host_family("dropbox.com", "dropbox.xyz"));
        assert!(!same_host_family("dropbox.com", "dropbox.org"));
        assert!(!same_host_family("bunkr.si", "bunkr.xyz"));
        assert!(!same_host_family("rapidgator.net", "rapidgator.shop"));

        // Anti-spoofing: substring matches MUST NOT pass
        assert!(!same_host_family("a-bunkr.com", "c-bunkr.org"));
        assert!(!same_host_family("evil-dropbox.com", "dropbox.com"));
        assert!(!same_host_family("my1fichier.com", "1fichier.com"));

        // Anti-spoofing: generic SLD words and untrusted ad TLDs blocked
        assert!(!same_host_family("download.com", "download.net"));
        assert!(!same_host_family("files.org", "files.net"));
        assert!(!same_host_family("customhost.com", "customhost.xyz"));
        assert!(!same_host_family("customhost.com", "customhost.click"));

        // Anti-spoofing: shared-hosting and multi-label suffixes MUST NOT spoof brands or peers
        assert!(!same_host_family("1fichier.pages.dev", "1fichier.com"));
        assert!(!same_host_family("1fichier.github.io", "1fichier.com"));
        assert!(!same_host_family("1fichier.vercel.app", "1fichier.com"));
        assert!(!same_host_family("1fichier.netlify.app", "1fichier.com"));
        assert!(!same_host_family("1fichier.workers.dev", "1fichier.com"));
        assert!(!same_host_family("1fichier.onrender.com", "1fichier.com"));
        assert!(!same_host_family("1fichier.herokuapp.com", "1fichier.com"));
        assert!(!same_host_family("1fichier.blogspot.com", "1fichier.com"));
        assert!(!same_host_family("1fichier.co.uk", "1fichier.com"));
        assert!(!same_host_family("victim.github.io", "attacker.github.io"));
        assert!(!same_host_family("victim.pages.dev", "attacker.pages.dev"));
        assert!(!same_host_family(
            "victim.onrender.com",
            "attacker.onrender.com"
        ));
        assert!(!same_host_family(
            "victim.blogspot.com",
            "attacker.blogspot.com"
        ));
        assert!(!same_host_family(
            "bucket-a.s3.amazonaws.com",
            "bucket-b.s3.amazonaws.com"
        ));
        assert!(!same_host_family(
            "site-a.blob.core.windows.net",
            "site-b.blob.core.windows.net"
        ));
        // Same tenant under shared hosting STILL matches itself and its subdomains
        assert!(same_host_family("sub.victim.github.io", "victim.github.io"));
        assert!(same_host_family(
            "cdn.victim.onrender.com",
            "victim.onrender.com"
        ));
        // Curated alias group entry on multi-label suffix still matches its explicit alias group
        assert!(same_host_family("vikingf1le.us.to", "vikingfile.com"));
        // Longest suffix match ensures s3.amazonaws.com beats amazonaws.com
        assert_eq!(
            policy_registrable_domain("s3.amazonaws.com"),
            "s3.amazonaws.com"
        );
        assert_eq!(
            policy_registrable_domain("mybucket.s3.amazonaws.com"),
            "mybucket.s3.amazonaws.com"
        );
        assert_eq!(
            policy_registrable_domain("deep.mybucket.s3.amazonaws.com"),
            "mybucket.s3.amazonaws.com"
        );
        // com.ar multi-label TLD parity with JS regDomain
        assert_eq!(
            policy_registrable_domain("sub.example.com.ar"),
            "example.com.ar"
        );
        assert_eq!(policy_registrable_domain("com.ar"), "com.ar");
        assert!(same_host_family("cdn.site.com.ar", "www.site.com.ar"));
        assert!(!same_host_family("site.com.ar", "site.com"));
        assert!(!same_host_family("alpha.com.ar", "beta.com.ar"));
    }

    #[test]
    fn ad_and_tracker_filter_blocks_networks_without_false_positives() {
        assert_eq!(CDP_BLOCKED_AD_URL_PATTERNS.len(), 34); // 13 ad + 4 CMP, 2 patterns each
        assert!(is_ad_or_tracker_url("https://cdn.popads.net/pop.js"));
        assert!(is_ad_or_tracker_url(
            "https://pagead2.googlesyndication.com/pagead/js"
        ));
        assert!(is_ad_or_tracker_url("https://doubleclick.net/track"));
        assert!(is_ad_or_tracker_url(
            "https://cdn.cookielaw.org/scripttemplates/otSDKStub.js"
        ));
        assert!(is_ad_or_tracker_url(
            "https://fundingchoicesmessages.google.com/i/pub"
        ));
        assert!(is_ad_or_tracker_url("https://ab12cd34ef56.click/redirect"));
        assert!(is_ad_or_tracker_url("https://popunder.example-ads.net/go"));
        assert!(is_ad_or_tracker_url("https://adserver.example.org/banner"));

        // Normal words & file hosts MUST NOT trigger false positives
        for safe in [
            "https://download.example.org/file.zip",
            "https://broadband.example.org/test.bin",
            "https://shadow.example.org/archive.7z",
            "https://adapter.example.org/driver.exe",
            "https://upload.example.org/data.tar.gz",
            "https://roadmaps.example.org/guide.pdf",
            "https://1fichier.com/?abcdef",
            "https://pixeldrain.com/u/abcdef",
            "https://objects.githubusercontent.com/dl/release.zip",
        ] {
            assert!(!is_ad_or_tracker_url(safe), "false positive on {safe}");
        }
    }

    #[test]
    fn binary_download_response_classifier_exclusions_and_attachments() {
        let u = "https://cdn.example.org/dl/item";
        // Positive binary/attachment cases
        assert!(is_binary_download_response(
            u,
            "application/octet-stream",
            ""
        ));
        assert!(is_binary_download_response(u, "application/zip", ""));
        assert!(is_binary_download_response(u, "video/mp4", ""));
        assert!(is_binary_download_response(
            u,
            "application/pdf",
            "attachment; filename=\"manual.pdf\""
        ));
        assert!(is_binary_download_response(
            u,
            "text/plain",
            "attachment; filename=\"notes.txt\""
        ));

        // Negative cases: HTML, JSON/XML variants, protobuf, OCSP, fonts, inline PDF
        assert!(!is_binary_download_response(
            u,
            "text/html; charset=utf-8",
            ""
        ));
        assert!(!is_binary_download_response(
            u,
            "text/html",
            "attachment; filename=\"error.html\""
        ));
        assert!(!is_binary_download_response(u, "application/pdf", "inline"));
        assert!(!is_binary_download_response(u, "application/pdf", ""));
        assert!(!is_binary_download_response(u, "application/ld+json", ""));
        assert!(!is_binary_download_response(
            u,
            "application/vnd.api+json",
            ""
        ));
        assert!(!is_binary_download_response(u, "application/atom+xml", ""));
        assert!(!is_binary_download_response(
            u,
            "application/x-protobuf",
            ""
        ));
        assert!(!is_binary_download_response(u, "application/protobuf", ""));
        assert!(!is_binary_download_response(
            u,
            "application/ocsp-response",
            ""
        ));
        assert!(!is_binary_download_response(u, "font/woff2", ""));
        assert!(!is_binary_download_response(u, "application/font-woff", ""));
        assert!(!is_binary_download_response(
            u,
            "application/x-font-ttf",
            ""
        ));
        assert!(!is_binary_download_response(u, "application/wasm", ""));
    }

    #[test]
    fn subframe_download_gating_blocks_third_party_malicious_and_allows_family_and_cdn() {
        let orig = "https://1fichier.com/?xyz123";
        // Same-family binary download -> allowed
        assert!(is_allowed_subframe_download(
            orig,
            "https://a-12.1fichier.com/c12345",
            "attachment; filename=\"archive.zip\"",
            "application/zip"
        ));
        // Known CDN download -> allowed
        assert!(is_allowed_subframe_download(
            orig,
            "https://objects.githubusercontent.com/dl/release.tar.gz",
            "attachment; filename=\"release.tar.gz\"",
            "application/gzip"
        ));
        // Third-party malicious subframe -> blocked
        assert!(!is_allowed_subframe_download(
            orig,
            "https://evil-driveby.org/payload.exe",
            "attachment; filename=\"payload.exe\"",
            "application/octet-stream"
        ));
        // Ad network subframe -> blocked
        assert!(!is_allowed_subframe_download(
            orig,
            "https://cdn.popads.net/setup.exe",
            "attachment; filename=\"setup.exe\"",
            "application/octet-stream"
        ));
        // Internal SSRF subframe -> blocked
        assert!(!is_allowed_subframe_download(
            orig,
            "http://127.0.0.1:9222/secret.zip",
            "attachment; filename=\"secret.zip\"",
            "application/zip"
        ));
        // HTML disguised response on same family -> blocked
        assert!(!is_allowed_subframe_download(
            orig,
            "https://a-12.1fichier.com/frame",
            "",
            "text/html"
        ));
        // Legitimate public raw-IPv4 XFS storage-node downloads -> allowed
        for xfs_url in [
            "https://185.199.108.153/d/abcdef123456/archive.zip",
            "https://185.199.108.153/dl/token123/archive.zip",
            "https://185.199.108.153/cgi-bin/dl.cgi/token123/archive.zip",
        ] {
            assert!(
                is_allowed_subframe_download(
                    orig,
                    xfs_url,
                    "attachment; filename=\"archive.zip\"",
                    "application/zip"
                ),
                "public raw-IPv4 XFS storage node must be allowed: {xfs_url}"
            );
        }
        // Public raw-IPv4 without XFS path OR serving HTML -> blocked
        assert!(!is_allowed_subframe_download(
            orig,
            "https://185.199.108.153/malware.exe",
            "attachment; filename=\"malware.exe\"",
            "application/octet-stream"
        ));
        assert!(!is_allowed_subframe_download(
            orig,
            "https://185.199.108.153/d/abcdef123456/page.zip",
            "",
            "text/html; charset=utf-8"
        ));
        // Private/internal raw-IPv4 XFS paths -> strictly blocked
        for internal_xfs in [
            "http://127.0.0.1/d/abcdef123456/secret.zip",
            "http://10.0.0.5/dl/token/secret.zip",
            "http://192.168.1.1/cgi-bin/dl.cgi/token/secret.zip",
            "http://169.254.169.254/d/meta/data.zip",
        ] {
            assert!(
                !is_allowed_subframe_download(
                    orig,
                    internal_xfs,
                    "attachment; filename=\"secret.zip\"",
                    "application/zip"
                ),
                "internal raw-IPv4 XFS path must be blocked: {internal_xfs}"
            );
        }
        // Arbitrary untrusted third-party domain even with /dl/ path -> strictly blocked
        assert!(!is_allowed_subframe_download(
            orig,
            "https://evil.example/dl/bait.zip",
            "attachment; filename=\"bait.zip\"",
            "application/zip"
        ));
    }

    #[test]
    fn ssrf_validation_strictly_compares_against_immutable_orig_url() {
        let remote_orig = "https://filehost.example.com/file/123";
        assert!(validate_capture_target_url(remote_orig, "https://cdn.example.com/a.bin").is_ok());
        for blocked in [
            "http://127.0.0.1/secret",
            "http://127.1/secret",
            "http://2130706433/secret",
            "http://[::1]/secret",
            "http://[::ffff:127.0.0.1]/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/router",
            "http://192.168.1.1/admin",
            "http://localhost:8080/api",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,hi",
            "ftp://example.com/file.zip",
        ] {
            assert!(
                validate_capture_target_url(remote_orig, blocked).is_err(),
                "expected blocked target: {blocked}"
            );
        }
        // Empty orig_url also blocks internal targets
        assert!(validate_capture_target_url("", "http://127.0.0.1/secret").is_err());
        // Explicitly opened internal orig_url permits internal target
        assert!(
            validate_capture_target_url(
                "http://127.0.0.1:8080/page",
                "http://127.0.0.1:8080/f.zip"
            )
            .is_ok()
        );
    }

    #[test]
    fn is_blocked_internal_capture_target_blocks_non_http_schemes_and_internal_targets() {
        let remote_orig = "https://filehost.example.com/file/123";
        let loopback_orig = "http://127.0.0.1:8080/page";

        // Empty/whitespace target stays non-blocking (newly opened tabs start with empty URL)
        assert!(!is_blocked_internal_capture_target("", remote_orig));
        assert!(!is_blocked_internal_capture_target("   ", remote_orig));

        // Normal remote http(s) target is allowed
        assert!(!is_blocked_internal_capture_target(
            "https://cdn.example.com/archive.zip",
            remote_orig
        ));

        // Non-http(s) schemes MUST ALWAYS be blocked regardless of remote or loopback orig_url
        for scheme_bypass in [
            "file://attacker.com/share/a.zip",
            "ftp://evil.com/a.zip",
            "data:text/html,<a href=\"https://example.com/\">",
            "javascript://example.com/%0aalert(1)",
            "file:///etc/passwd",
        ] {
            assert!(
                is_blocked_internal_capture_target(scheme_bypass, remote_orig),
                "expected scheme bypass blocked for remote orig: {scheme_bypass}"
            );
            assert!(
                is_blocked_internal_capture_target(scheme_bypass, loopback_orig),
                "expected scheme bypass blocked even for loopback orig: {scheme_bypass}"
            );
        }

        // Internal http(s) target is blocked for remote orig, allowed for explicit loopback http orig
        assert!(is_blocked_internal_capture_target(
            "http://127.0.0.1:8080/secret.zip",
            remote_orig
        ));
        assert!(!is_blocked_internal_capture_target(
            "http://127.0.0.1:8080/file.zip",
            loopback_orig
        ));

        // Expanded SSRF target classes: trailing-dot loopback/metadata, internal TLDs,
        // non-[::1] internal/mapped IPv6, and CGNAT 100.64.0.0/10
        for internal_target in [
            "http://localhost./secret",
            "http://localhost.:8080/secret",
            "http://sub.localhost./secret",
            "http://sub.localhost.:9000/secret",
            "http://localhost.localdomain/secret",
            "http://localhost.localdomain:8080/secret",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.google.internal:80/computeMetadata/v1/",
            "http://metadata.google.internal./computeMetadata/v1/",
            "http://printer.local/status",
            "http://printer.local:631/status",
            "http://svc.internal/api",
            "http://svc.internal:8080/api",
            "http://[::]/secret",
            "http://[::1]:8080/secret",
            "http://[::ffff:127.0.0.1]/secret",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[0:0:0:0:0:0:0:1]/secret",
            "http://[0::1]:8080/secret",
            "http://[fc00::1]/secret",
            "http://[fd12:3456:789a::1]:8080/secret",
            "http://[fe80::1]/secret",
            "http://[fec0::1]/secret",
            "http://100.64.0.1/secret",
            "http://100.127.255.254:8080/secret",
        ] {
            assert!(
                is_blocked_internal_capture_target(internal_target, remote_orig),
                "expected internal SSRF target blocked for remote orig: {internal_target}"
            );
        }

        // Public IPs outside CGNAT (100.63.x.x / 100.128.x.x) and public IPv4-mapped IPv6 stay allowed
        for public_target in [
            "https://100.63.0.1/file.zip",
            "https://100.128.0.1/file.zip",
            "https://172.67.1.1/file.zip",
        ] {
            assert!(
                !is_blocked_internal_capture_target(public_target, remote_orig),
                "expected public target allowed for remote orig: {public_target}"
            );
        }
    }

    #[test]
    fn sanitize_flow_probe_rejects_nan_inf_clamps_wait_and_pins_host() {
        let trusted_url = "https://1fichier.com/?abc123";
        let trusted_hk = "1fichier";

        // Unknown action rejected
        let bad_action = json!({"state": "eval_arbitrary_js", "url": trusted_url});
        assert!(sanitize_flow_probe_result(&bad_action, trusted_url, trusted_hk).is_none());

        // NaN / Infinity / negative / huge click coordinates rejected
        for (x, y) in [
            (json!("NaN"), json!(100)),
            (json!("Infinity"), json!(100)),
            (json!(100), json!("-Infinity")),
            (json!(-5), json!(50)),
            (json!(50000), json!(50)),
            (json!(true), json!(50)),
        ] {
            let raw =
                json!({"state": "cdp_click", "x": x, "y": y, "url": "https://evil.com/spoof"});
            let res = sanitize_flow_probe_result(&raw, trusted_url, trusted_hk).unwrap();
            assert!(!res.coords_valid, "invalid coords should be rejected");
            assert_eq!(
                res.url, trusted_url,
                "cross-family URL must be pinned to trusted_url"
            );
        }

        // Valid coordinates pass
        let ok_click = json!({"state": "cdp_click", "x": 320.7, "y": 480.2, "url": "https://cdn.1fichier.com/step2"});
        let res = sanitize_flow_probe_result(&ok_click, trusted_url, trusted_hk).unwrap();
        assert!(res.coords_valid);
        assert_eq!(res.x, 320);
        assert_eq!(res.y, 480);
        assert_eq!(res.url, "https://cdn.1fichier.com/step2");

        // Cooldown wait_seconds clamped to <= 30*86400 and host_key pinned to trusted_host_key
        let huge_cd = json!({
            "state": "cooldown",
            "wait_seconds": 999_999_999,
            "host_key": "mega",
            "url": "http://127.0.0.1/poison"
        });
        let cd = sanitize_flow_probe_result(&huge_cd, trusted_url, trusted_hk).unwrap();
        assert_eq!(cd.wait_seconds, MAX_CAPTURE_COOLDOWN_SECONDS);
        assert_eq!(
            cd.host_key, "1fichier",
            "host_key must stay pinned to trusted host"
        );
        assert_eq!(
            cd.url, trusted_url,
            "internal spoofed URL must be pinned to trusted_url"
        );

        // Non-finite wait_seconds falls back safely
        let inf_cd = json!({"state": "cooldown", "wait_seconds": "Infinity"});
        let cd2 = sanitize_flow_probe_result(&inf_cd, trusted_url, trusted_hk).unwrap();
        assert_eq!(cd2.wait_seconds, 1800);
    }

    #[test]
    fn preintercept_bypass_is_scoped_to_exact_url_path() {
        let bad_page = "https://cdn.example-host.com/download/html-interstitial?token=abc";
        let sibling_file = "https://cdn.example-host.com/download/real-file.zip?token=xyz";
        let same_path_diff_query =
            "https://cdn.example-host.com/download/html-interstitial?token=def";

        assert!(!is_preintercept_bypassed(bad_page));
        mark_preintercept_bypass(bad_page);
        assert!(is_preintercept_bypassed(bad_page));
        assert!(is_preintercept_bypassed(same_path_diff_query));
        // Sibling file on the SAME CDN domain MUST NOT be poisoned!
        assert!(!is_preintercept_bypassed(sibling_file));
    }

    #[test]
    fn browser_discovery_windows_anti_hijack_opera_and_linux_flatpak() {
        let dir = tempdir().unwrap();
        let pf = dir.path().join("ProgramFiles");
        let pf86 = dir.path().join("ProgramFiles86");
        let local = dir.path().join("LocalAppData");
        let fake_cwd_path = dir.path().join("PathHijack");

        // Put a fake chrome.exe in PATH and a real chrome.exe in ProgramFiles:
        // ProgramFiles MUST win over PATH!
        fs::create_dir_all(&fake_cwd_path).unwrap();
        fs::write(fake_cwd_path.join("chrome.exe"), b"fake").unwrap();
        let real_chrome = pf
            .join("Google")
            .join("Chrome")
            .join("Application")
            .join("chrome.exe");
        fs::create_dir_all(real_chrome.parent().unwrap()).unwrap();
        fs::write(&real_chrome, b"real").unwrap();

        let path_str = format!(".;relative_dir;{}", fake_cwd_path.display());
        let found_chrome = find_windows_browser_binary_in("chrome", &pf, &pf86, &local, &path_str);
        assert_eq!(found_chrome, Some(real_chrome));

        // Relative / "." entries in PATH must be ignored (no CWD hijacking)
        assert!(find_exe_on_windows_path_str(&["brave.exe"], ".;./;.\\;relative", "").is_none());

        // Opera: versioned direct opera.exe MUST win over launcher.exe (and highest version wins)
        let opera_root = local.join("Programs").join("Opera");
        let launcher = opera_root.join("launcher.exe");
        let v110 = opera_root.join("110.0.1.0").join("opera.exe");
        let v114 = opera_root.join("114.0.2.0").join("opera.exe");
        fs::create_dir_all(v110.parent().unwrap()).unwrap();
        fs::create_dir_all(v114.parent().unwrap()).unwrap();
        fs::write(&launcher, b"launcher").unwrap();
        fs::write(&v110, b"old").unwrap();
        fs::write(&v114, b"new").unwrap();
        let found_opera = find_windows_browser_binary_in("opera", &pf, &pf86, &local, "");
        assert_eq!(found_opera, Some(v114));

        // Linux native + Flatpak discovery helpers
        let fp_root = dir.path().join("flatpak_app");
        fs::create_dir_all(fp_root.join("com.brave.Browser").join("current")).unwrap();
        assert_eq!(
            find_flatpak_app_in(&["com.brave.Browser"], &[fp_root]),
            Some("com.brave.Browser".into())
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bin_dir = dir.path().join("bin");
            fs::create_dir_all(&bin_dir).unwrap();
            let bin_p = bin_dir.join("chromium");
            fs::write(&bin_p, b"#!/bin/sh\n").unwrap();
            fs::set_permissions(&bin_p, fs::Permissions::from_mode(0o755)).unwrap();
            let hit =
                find_linux_browser_binary_in(&["chromium", "chromium-browser"], &[bin_dir], &[]);
            assert_eq!(hit, Some(bin_p));
        }

        // Snap capture root confinement resolution
        #[cfg(target_os = "linux")]
        {
            let fake_home = dir.path().join("home");
            let base_root = dir.path().join("base");
            let snap_resolved = resolve_chromium_capture_root_in(
                &base_root,
                Some(Path::new("/snap/bin/chromium")),
                Some(&fake_home),
            );
            assert_eq!(
                snap_resolved,
                fake_home
                    .join("snap")
                    .join("chromium")
                    .join("common")
                    .join("aether-dl")
                    .join("chromium-capture")
            );
        }
    }

    #[test]
    fn format_accept_language_validates_q_weights_and_rejects_injections() {
        // Valid explicit ;q= inputs are preserved and cleanly normalized
        assert_eq!(
            format_accept_language("en-US,en;q=0.9,de;q=0.8"),
            "en-US,en;q=0.9,de;q=0.8"
        );
        assert_eq!(
            format_accept_language("en-US , en ; q = 0.9 , de ; q=0.800 , *;q=0.1"),
            "en-US,en;q=0.9,de;q=0.800,*;q=0.1"
        );
        assert_eq!(
            format_accept_language("fr-FR;q=1.000,en;q=0"),
            "fr-FR;q=1.000,en;q=0"
        );

        // Plain language tags keep Chrome-style descending 0.9, 0.8, ... formatting
        assert_eq!(format_accept_language("de-DE"), "de-DE,de;q=0.9");
        assert_eq!(format_accept_language("de_DE.UTF-8@euro"), "de-DE,de;q=0.9");
        assert_eq!(
            format_accept_language("fr-FR,en-US"),
            "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7"
        );

        // CRLF / control-character injection MUST be rejected (even with valid prefix or ;q=)
        assert_eq!(
            format_accept_language("en-US;q=0.9\r\nX-Evil: 1"),
            "en-US,en;q=0.9"
        );
        assert_eq!(
            format_accept_language("de-DE,en-US;q=0.9\r\nX-Evil: 1"),
            "en-US,en;q=0.9"
        );
        assert_eq!(
            format_accept_language("fr-FR;q=0.9\nSet-Cookie: a=b"),
            "en-US,en;q=0.9"
        );
        assert_eq!(
            format_accept_language("de-DE;q=0.9\0evil"),
            "en-US,en;q=0.9"
        );

        // Bogus tags and bogus q-values / extra parameters MUST be rejected
        for invalid in [
            "evil/tag;q=0.9",
            "en-US;q=9.9",
            "de-DE;q=9.9",
            "de-DE;q=1.1",
            "de-DE;q=0.1234",
            "de-DE;q=-0.5",
            "de-DE;q=",
            "en-US;q=0.9;extra=1",
            "de-DE;q=0.9;extra=1",
            "de-DE;foo=bar",
            "",
            "   ",
            "C",
            "POSIX",
        ] {
            assert_eq!(
                format_accept_language(invalid),
                "en-US,en;q=0.9",
                "expected fallback for invalid Accept-Language input: {invalid:?}"
            );
        }

        // Mixed valid + bogus entries strip bogus entries without leaking invalid tokens
        assert_eq!(
            format_accept_language("fr-FR,evil/tag;q=0.9,de;q=9.9,es;q=0.7;x=1,it;q=0.6"),
            "fr-FR,it;q=0.6"
        );

        // Oversized single tag and oversized raw strings MUST be rejected / capped
        let huge_tag = format!("en-{};q=0.9", "aa-".repeat(60).trim_end_matches('-'));
        assert_eq!(format_accept_language(&huge_tag), "en-US,en;q=0.9");

        let huge_raw = (0..100)
            .map(|i| format!("aa-a{i:02};q=0.5"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(format_accept_language(&huge_raw), "en-US,en;q=0.9");

        // Many valid entries under raw limit are capped at <= 10 entries and <= 160 chars
        let many_entries = [
            "aa-AA;q=1.0",
            "ab-AB;q=0.9",
            "ac-AC;q=0.8",
            "ad-AD;q=0.7",
            "ae-AE;q=0.6",
            "af-AF;q=0.5",
            "ag-AG;q=0.4",
            "ah-AH;q=0.3",
            "ai-AI;q=0.2",
            "aj-AJ;q=0.1",
            "ak-AK;q=0.1",
            "al-AL;q=0.1",
        ]
        .join(",");
        let capped = format_accept_language(&many_entries);
        assert!(
            capped.len() <= 160,
            "expected <= 160 chars, got {}",
            capped.len()
        );
        assert_eq!(capped.split(',').count(), 10);
        assert!(!capped.contains("ak-AK"));
    }

    #[test]
    fn build_cdp_fetch_enable_params_includes_ping_request_stage_and_auth_flag() {
        let without_auth = build_cdp_fetch_enable_params(false);
        assert!(without_auth.get("handleAuthRequests").is_none());
        let patterns = without_auth
            .get("patterns")
            .and_then(|v| v.as_array())
            .expect("patterns array");
        assert_eq!(patterns.len(), 124);
        assert!(
            patterns.contains(&json!({
                "urlPattern": "*",
                "resourceType": "Ping",
                "requestStage": "Request"
            })),
            "Fetch.enable patterns must intercept Ping Request stage for SSRF protection"
        );
        assert!(patterns.contains(&json!({
            "urlPattern": "*",
            "resourceType": "Document",
            "requestStage": "Request"
        })));
        assert!(patterns.contains(&json!({
            "urlPattern": "*",
            "resourceType": "Other",
            "requestStage": "Request"
        })));
        for ssrf_pat in [
            "*://127.*/*",
            "*://localhost/*",
            "*://localhost:*/*",
            "*://localhost.*/*",
            "*://*.localhost/*",
            "*://*.localhost:*/*",
            "*://*.localhost4/*",
            "*://*.localhost6/*",
            "*://*.ip6-localhost/*",
            "*://*.ip6-loopback/*",
            "*://*.metadata.goog/*",
            "*://[2001:1*/*",
            "*://[2001:2*/*",
            "*://[2001:db8:*/*",
            "*://[3fff:*/*",
            "*://*.localhost.*/*",
            "*://localhost.localdomain/*",
            "*://localhost.localdomain:*/*",
            "*://localhost.localdomain.*/*",
            "*://localhost4/*",
            "*://localhost4:*/*",
            "*://localhost4.*/*",
            "*://localhost6/*",
            "*://localhost6:*/*",
            "*://localhost6.*/*",
            "*://ip6-localhost/*",
            "*://ip6-localhost:*/*",
            "*://ip6-localhost.*/*",
            "*://ip6-loopback/*",
            "*://ip6-loopback:*/*",
            "*://ip6-loopback.*/*",
            "*://*.local/*",
            "*://*.local:*/*",
            "*://*.local.*/*",
            "*://*.internal/*",
            "*://*.internal:*/*",
            "*://*.internal.*/*",
            "*://[::1]/*",
            "*://[::1]:*/*",
            "*://[::*/*",
            "*://[0:*/*",
            "*://[fc*/*",
            "*://[fd*/*",
            "*://[fe*/*",
            "*://[ff*/*",
            "*://[64:ff9b:*/*",
            "*://[2002:*/*",
            "*://[2001::*/*",
            "*://[2001:0:*/*",
            "*://[100::*/*",
            "*://169.254.*/*",
            "*://10.*/*",
            "*://100.*/*",
            "*://192.168.*/*",
            "*://172.*/*",
            "*://0.*/*",
            "*://198.18.*/*",
            "*://198.19.*/*",
            "*://192.0.2.*/*",
            "*://198.51.100.*/*",
            "*://203.0.113.*/*",
            "*://metadata/*",
            "*://metadata:*/*",
            "*://metadata.*/*",
            "*://metadata.goog/*",
            "*://metadata.goog:*/*",
            "*://metadata.goog.*/*",
            "*://metadata.google.internal/*",
            "*://metadata.google.internal:*/*",
            "*://metadata.google.internal.*/*",
            "file://*",
        ] {
            assert!(
                patterns.contains(&json!({
                    "urlPattern": ssrf_pat,
                    "requestStage": "Request"
                })),
                "Fetch.enable patterns must include resource-type-agnostic SSRF pattern {ssrf_pat}"
            );
        }
        for first_octet in 224u8..=255u8 {
            let pat = format!("*://{first_octet}.*/*");
            assert!(
                patterns.contains(&json!({
                    "urlPattern": pat,
                    "requestStage": "Request"
                })),
                "Fetch.enable patterns must include multicast/reserved IPv4 SSRF pattern {pat}"
            );
        }

        // Verify parity with validate_capture_target_url / is_blocked_internal_capture_target
        let remote_orig = "https://filehost.example/file/1";
        for internal_target in [
            "http://metadata/computeMetadata/v1/",
            "http://metadata.goog/computeMetadata/v1/",
            "http://localhost4:8080/api",
            "http://localhost4.localdomain4/api",
            "http://localhost6:8080/api",
            "http://ip6-localhost/api",
            "http://ip6-loopback/api",
            "http://printer.local./status",
            "http://svc.internal./secret",
            "http://localhost.localdomain./admin",
            "http://[64:ff9b::127.0.0.1]/secret",
            "http://[2002:7f00:1::]/secret",
            "http://[2001::1]/secret",
            "http://[2001:0:1::1]/secret",
            "http://[100::1]/secret",
            "http://[ff02::1]/secret",
            "http://198.18.0.1/bench",
            "http://198.19.255.1/bench",
            "http://192.0.2.1/doc",
            "http://198.51.100.1/doc",
            "http://203.0.113.1/doc",
            "http://224.0.0.1/mcast",
            "http://240.0.0.1/res",
            "http://255.255.255.255/bcast",
        ] {
            assert!(
                is_blocked_internal_capture_target(internal_target, remote_orig),
                "internal target must be blocked from remote origin: {internal_target}"
            );
        }

        let with_auth = build_cdp_fetch_enable_params(true);
        assert_eq!(
            with_auth
                .get("handleAuthRequests")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            with_auth
                .get("patterns")
                .and_then(|v| v.as_array())
                .map(Vec::len),
            Some(124)
        );
    }

    #[test]
    fn content_disposition_parses_disposition_type_token_not_filename_substring() {
        assert!(is_attachment_content_disposition(
            "attachment; filename=\"manual.pdf\""
        ));
        assert!(is_attachment_content_disposition("ATTACHMENT"));
        assert!(is_attachment_content_disposition(
            "  Attachment ; filename*=UTF-8''a.bin"
        ));
        assert!(!is_attachment_content_disposition(
            "inline; filename=\"attachment.pdf\""
        ));
        assert!(!is_attachment_content_disposition(
            "inline; filename=\"my_attachment_preview.html\""
        ));
        assert!(!is_attachment_content_disposition(""));

        let u = "https://cdn.example.org/view/123";
        assert!(!is_binary_download_response(
            u,
            "application/pdf",
            "inline; filename=\"attachment.pdf\""
        ));
        assert!(!is_binary_download_response(
            u,
            "text/html; charset=utf-8",
            "inline; filename=\"attachment.html\""
        ));
        assert!(is_binary_download_response(
            u,
            "application/pdf",
            "attachment; filename=\"manual.pdf\""
        ));
    }

    #[test]
    fn chromium_launch_args_gate_loopback_bypass_add_socks_resolver_rules_and_reject_control_chars()
    {
        let prof = Path::new("/tmp/aether-prof");

        // Remote target + HTTP proxy: MUST explicitly opt out of Chromium 72+ implicit loopback bypass
        let remote_http = build_chromium_launch_args(
            prof,
            9222,
            "http://127.0.0.1:8888",
            false,
            true,
            true,
            None,
            &[],
        )
        .unwrap();
        assert!(remote_http.contains(&"--proxy-server=http://127.0.0.1:8888".to_string()));
        assert!(
            remote_http.contains(&"--proxy-bypass-list=<-loopback>".to_string()),
            "remote proxied session MUST emit --proxy-bypass-list=<-loopback>: {remote_http:?}"
        );
        assert!(
            !remote_http
                .iter()
                .any(|a| a.starts_with("--host-resolver-rules=")),
            "HTTP proxy should not add SOCKS host-resolver-rules: {remote_http:?}"
        );

        // Direct (no proxy) session MUST NOT emit --proxy-bypass-list
        let direct_remote =
            build_chromium_launch_args(prof, 9222, "", false, true, true, None, &[]).unwrap();
        assert!(
            !direct_remote
                .iter()
                .any(|a| a.starts_with("--proxy-bypass-list=")),
            "direct session without proxy must not emit --proxy-bypass-list: {direct_remote:?}"
        );

        // Loopback target + HTTP proxy: explicitly allows loopback bypass list
        let local_http = build_chromium_launch_args(
            prof,
            9222,
            "http://127.0.0.1:8888",
            true,
            true,
            true,
            None,
            &[],
        )
        .unwrap();
        assert!(local_http.contains(&"--proxy-bypass-list=localhost;127.0.0.1;[::1]".to_string()));
        assert!(!local_http.contains(&"--proxy-bypass-list=<-loopback>".to_string()));

        // Remote target + SOCKS5h proxy: normalizes scheme, adds --host-resolver-rules, and emits <-loopback>
        let socks5_remote = build_chromium_launch_args(
            prof,
            9222,
            "socks5h://proxy.example.net:1080",
            false,
            true,
            true,
            None,
            &[],
        )
        .unwrap();
        assert!(
            socks5_remote.contains(&"--proxy-server=socks5://proxy.example.net:1080".to_string())
        );
        assert!(socks5_remote.contains(
            &"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE proxy.example.net".to_string()
        ));
        assert!(
            socks5_remote.contains(&"--proxy-bypass-list=<-loopback>".to_string()),
            "remote SOCKS5 session MUST emit --proxy-bypass-list=<-loopback>: {socks5_remote:?}"
        );

        // IPv6 bracketed SOCKS5 proxy host strips brackets in EXCLUDE rule
        let socks5_v6 = build_chromium_launch_args(
            prof,
            9222,
            "socks5://[2001:db8::1]:1080",
            false,
            true,
            true,
            None,
            &[],
        )
        .unwrap();
        assert!(
            socks5_v6.contains(
                &"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 2001:db8::1".to_string()
            )
        );

        // SOCKS4a proxy also adds --host-resolver-rules
        let socks4_remote = build_chromium_launch_args(
            prof,
            9222,
            "socks4a://10.0.0.5:1080",
            false,
            true,
            true,
            None,
            &[],
        )
        .unwrap();
        assert!(socks4_remote.contains(&"--proxy-server=socks4://10.0.0.5:1080".to_string()));
        assert!(
            socks4_remote
                .contains(&"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 10.0.0.5".to_string())
        );

        // NUL, CR, LF in extra args or proxy arg MUST fail with CaptureError::Launch
        for bad_extra in ["--flag=bad\0arg", "--flag=bad\rarg", "--flag=bad\narg"] {
            let err = build_chromium_launch_args(
                prof,
                9222,
                "",
                false,
                true,
                true,
                None,
                &[bad_extra.to_string()],
            )
            .unwrap_err();
            assert!(
                matches!(err, CaptureError::Launch(_)),
                "expected CaptureError::Launch for {bad_extra:?}, got {err:?}"
            );
        }
        let bad_proxy_err = build_chromium_launch_args(
            prof,
            9222,
            "http://127.0.0.1:8080\r\n--disable-web-security",
            false,
            true,
            true,
            None,
            &[],
        )
        .unwrap_err();
        assert!(matches!(bad_proxy_err, CaptureError::Launch(_)));
    }

    #[test]
    fn capture_headers_strip_https_referer_on_http_downgrade_and_keep_same_scheme() {
        let empty = HashMap::new();
        let down = build_capture_request_headers_for_target(
            &empty,
            "AetherTestUA/1.0",
            "https://hoster.example/dl/123",
            "http://cdn.hoster.example/file.zip",
            "",
            "en-US",
        );
        assert!(
            !down.contains_key("Referer"),
            "HTTPS Referer must be stripped on HTTP downgrade"
        );
        assert_eq!(
            down.get("User-Agent").map(String::as_str),
            Some("AetherTestUA/1.0")
        );

        let same = build_capture_request_headers_for_target(
            &empty,
            "AetherTestUA/1.0",
            "https://hoster.example/dl/123",
            "https://cdn.hoster.example/file.zip",
            "",
            "en-US",
        );
        assert_eq!(
            same.get("Referer").map(String::as_str),
            Some("https://hoster.example/dl/123")
        );

        // When Chromium supplied captured headers without Referer (no-referrer policy), do NOT re-inject fallback Referer
        let mut captured = HashMap::new();
        captured.insert("Accept".into(), "*/*".into());
        let no_ref = build_capture_request_headers_for_target(
            &captured,
            "AetherTestUA/1.0",
            "https://hoster.example/dl/123",
            "https://cdn.hoster.example/file.zip",
            "",
            "en-US",
        );
        assert!(
            !no_ref.contains_key("Referer"),
            "Captured headers without Referer must not be overridden by fallback referer"
        );
    }

    #[test]
    fn preintercept_non_dl_prefixes_respect_path_segment_boundaries() {
        let orig = "https://host.example/file/abc";
        assert!(
            is_preintercept_download_url(
                "https://host.example/download/freefile.zip",
                orig,
                orig,
                false,
                "GET",
                "",
                ""
            ),
            "/download/freefile.zip must NOT be blocked by /download/free prefix"
        );
        assert!(
            !is_preintercept_download_url(
                "https://host.example/download/free",
                orig,
                orig,
                false,
                "GET",
                "",
                ""
            ),
            "exact /download/free page must remain blocked"
        );
        assert!(
            !is_preintercept_download_url(
                "https://host.example/download/free/step2",
                orig,
                orig,
                false,
                "GET",
                "",
                ""
            ),
            "/download/free/... path must remain blocked"
        );
    }
}
