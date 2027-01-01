// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Universal Link Analyzer & LinkGrabber pipeline:
//! - URL extraction, Base64 decoding, `hxxp` normalization, and `[01-10]` Cartesian expansion
//! - Offline static redirector unwrapping & online redirect chain / AdF.ly `ysmm` decoding
//! - Host speed-tier classification (`debrid` / `fast` / `standard` / `throttled`)
//! - Media stream catalog extraction & bidirectional Container <-> Resolution <-> Codec sync
//! - Bounded-concurrency `yt-dlp` JSON analyzer with cookie-less fallback
//! - Deep HTML page download-link scraper (4 MiB cap, CAPTCHA rejection, speed sorting)
//! - Full 16-step `analyze_url` classification pipeline

use std::collections::{HashMap, HashSet};
use std::env;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};

use aether_core::models::{GrabbedItem, MediaStreamInfo, infer_category};
use aether_core::platform::{
    configure_async_background_command, find_binary, kill_process_tree_async,
};
use aether_core::quotas::host_key_from_url;
use aether_core::security::{
    is_internal_url, is_loopback_url, normalize_host_dots, sanitize_filename,
};
use aether_net::adapters::probe_ftp;
use aether_net::client::{
    detect_captcha_or_challenge, filename_from_url, origin_referer, probe_http_with_client_guarded,
    send_with_redirects_guarded,
};
use aether_net::mega::resolve_mega_url;
use aether_net::{DEFAULT_USER_AGENT, NetError};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE as B64_URL};
use http::Method;
use percent_encoding::percent_decode_str;
use regex::Regex;
use scraper::{Html, Selector};
use serde_json::Value;
use tokio::sync::Semaphore;
use url::Url;

use crate::bencode::{
    MAX_MAGNET_TORRENT_BYTES, analyze_torrent_source, read_bounded_torrent_bytes,
    resolve_local_torrent_path,
};
use crate::debrid::{
    is_debrid_only_host, is_debrid_supported_host_with_local_address,
    unrestrict_link_with_local_address,
};
use crate::direct_code::resolve_file_host;
use crate::{
    FAST_FREE_HOSTS, KNOWN_MEDIA_HOSTS, MAX_RESOLVER_HTML_BYTES, ResolverContext, ResolverError,
    build_initial_jar, build_resolver_client, check_proxy_hop, host_matches_domain, html_unescape,
    is_bunkr_or_cyberdrop, is_direct_extension, is_file_host, is_remote_to_internal,
    is_viking_mirror, make_error_item, make_proxy_hop_guard, map_net_err, redact_err_for_ctx,
    resolve_relative_url, same_site_for_cookies, send_get_single, try_read_bounded_bytes,
    try_read_bounded_text,
};

/// 12 plain URL shorteners followed automatically during redirect unwrapping.
pub const PLAIN_SHORTENER_DOMAINS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "v.gd",
    "rb.gy",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "ow.ly",
    "buff.ly",
    "tiny.cc",
];

/// 19 interactive ad-shortener domains handled via static decode (`ysmm`) or browser capture.
pub const AD_SHORTENER_DOMAINS: &[&str] = &[
    "adf.ly",
    "ouo.io",
    "ouo.press",
    "linkvertise.com",
    "exe.io",
    "cuty.io",
    "shrinkme.io",
    "shorte.st",
    "festyy.com",
    "gestyy.com",
    "work.ink",
    "loot-link.com",
    "lootdest.org",
    "fc.lc",
    "gplinks.co",
    "clk.sh",
    "droplink.co",
    "ziplinker.net",
    "v2links.com",
];

const KNOWN_QUERY_REDIRECT_HOSTS: &[&str] = &[
    "l.facebook.com",
    "lm.facebook.com",
    "out.reddit.com",
    "l.instagram.com",
    "t.umblr.com",
    "vk.com",
    "exit.sc",
    "steamcommunity.com",
    "away.vk.com",
];

const NON_MEDIA_BINARY_EXTS: &[&str] = &[
    ".zip",
    ".7z",
    ".rar",
    ".tar",
    ".gz",
    ".tgz",
    ".xz",
    ".txz",
    ".bz2",
    ".zst",
    ".iso",
    ".img",
    ".dmg",
    ".exe",
    ".msi",
    ".deb",
    ".rpm",
    ".apk",
    ".appimage",
    ".pkg",
    ".bin",
    ".pdf",
    ".epub",
    ".docx",
    ".xlsx",
    ".pptx",
    ".torrent",
];

const DEEP_SCAN_SKIP_EXTS: &[&str] = &[".json", ".xml", ".svg", ".webp", ".ico", ".css", ".js"];

const MEDIA_EXTS: &[&str] = &[
    ".mp4", ".webm", ".mkv", ".ts", ".mp3", ".flac", ".m4a", ".opus", ".ogg", ".wav", ".mov",
    ".flv", ".avi",
];

/// Ordered video resolution tiers: `(id, height_band, always_show)`.
type ResolutionTier = (&'static str, Option<(u32, u32)>, bool);

const RESOLUTION_TIERS: &[ResolutionTier] = &[
    ("best", None, true),
    ("2160p", Some((2000, 9999)), true),
    ("1440p", Some((1300, 1999)), false),
    ("1080p", Some((960, 1299)), true),
    ("720p", Some((640, 959)), true),
    ("480p", Some((420, 639)), false),
    ("360p", Some((300, 419)), false),
    ("240p", Some((200, 299)), false),
    ("144p", Some((1, 199)), false),
];

const DEFAULT_MEDIA_FORMATS: &[&str] = &[
    "best",
    "2160p",
    "1440p",
    "1080p",
    "720p",
    "480p",
    "360p",
    "audio_mp3",
    "audio_flac",
];

fn typical_video_kbps(tier: &str) -> u64 {
    match tier {
        "2160p" => 16_000,
        "1440p" => 9_000,
        "1080p" | "best" => 5_000,
        "720p" => 2_500,
        "480p" => 1_200,
        "360p" => 700,
        "240p" => 400,
        "144p" => 200,
        _ => 5_000,
    }
}

fn codec_rank(codec: &str) -> u8 {
    match codec {
        "av01" => 0,
        "vp9" => 1,
        "hevc" => 2,
        "avc1" => 3,
        _ => 99,
    }
}

fn tier_band(tier_id: &str) -> Option<(u32, u32)> {
    RESOLUTION_TIERS
        .iter()
        .find(|(id, _, _)| *id == tier_id)
        .and_then(|(_, band, _)| *band)
}

fn ytdlp_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(3)))
}

// ── URL Extraction, Base64 Decoding & Pattern Expansion ────────────────────────────────────

fn url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)magnet:\?[^\s"'<>]+|(?:https?|hxxps?|ftps?|ftp)://[^\s"'<>]+|data:[a-zA-Z0-9.+/-]+(?:;base64)?,[A-Za-z0-9+/=%_-]+"#,
        )
        .unwrap()
    })
}

fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

fn decode_base64_urls(raw_text: &str) -> String {
    static B64_RE: OnceLock<Regex> = OnceLock::new();
    let re = B64_RE.get_or_init(|| {
        Regex::new(
            r"(?:aHR0cHM6Ly[A-Za-z0-9+/=]{8,}|aHR0cDov[A-Za-z0-9+/=]{8,}|ZnRwczovL[w-z0-9+/][A-Za-z0-9+/=]{7,}|ZnRwOi8v[A-Za-z0-9+/=]{8,}|bWFnbmV0Oj[A-Za-z0-9+/=]{8,})",
        )
        .unwrap()
    });

    let url_spans: Vec<(usize, usize)> = url_regex()
        .find_iter(raw_text)
        .map(|m| (m.start(), m.end()))
        .collect();

    let bytes = raw_text.as_bytes();
    let mut extras = Vec::new();
    for m in re.find_iter(raw_text) {
        let ms = m.start();
        let me = m.end();
        // Enforce non-b64 boundary before and after candidate (Rust regex has no lookarounds)
        if ms > 0 {
            let prev = bytes[ms - 1];
            if prev.is_ascii_alphanumeric() || prev == b'+' || prev == b'/' {
                continue;
            }
        }
        if me < bytes.len() && is_b64_char(bytes[me]) {
            continue;
        }
        if url_spans.iter().any(|&(us, ue)| us <= ms && me <= ue) {
            continue;
        }
        let cand = m.as_str();
        if cand.len() > 16396 {
            continue;
        }
        let pad_len = (4 - (cand.len() % 4)) % 4;
        let padded = format!("{cand}{}", "=".repeat(pad_len));
        if let Ok(raw) = B64_STD.decode(padded.as_bytes()) {
            let decoded = String::from_utf8_lossy(&raw).trim().to_string();
            let low = decoded.to_ascii_lowercase();
            if low.starts_with("http://")
                || low.starts_with("https://")
                || low.starts_with("ftp://")
                || low.starts_with("ftps://")
                || low.starts_with("magnet:?")
            {
                extras.push(decoded);
            }
        }
    }

    if extras.is_empty() {
        raw_text.to_string()
    } else {
        format!("{raw_text}\n{}", extras.join("\n"))
    }
}

/// Expand JDownloader-style numeric bracket ranges (e.g. `s[01-02]e[01-05].mkv`) up to `max_items`
/// preserving leading zeros.
pub fn expand_url_pattern(url: &str, max_items: usize) -> Vec<String> {
    const MAX_PATTERN_GROUPS: usize = 8;
    static RANGE_RE: OnceLock<Regex> = OnceLock::new();
    let re = RANGE_RE.get_or_init(|| Regex::new(r"\[(\d{1,8})-(\d{1,8})\]").unwrap());

    let mut matches = Vec::new();
    let mut total: usize = 1;
    for caps in re.captures_iter(url) {
        if matches.len() >= MAX_PATTERN_GROUPS {
            return vec![url.to_string()];
        }
        let full = caps.get(0).unwrap();
        let start_s = caps.get(1).unwrap().as_str();
        let end_s = caps.get(2).unwrap().as_str();
        let (Ok(start_n), Ok(end_n)) = (start_s.parse::<usize>(), end_s.parse::<usize>()) else {
            return vec![url.to_string()];
        };
        if end_n < start_n {
            return vec![url.to_string()];
        }
        let count = end_n - start_n + 1;
        total = total.saturating_mul(count);
        if total > max_items {
            return vec![url.to_string()];
        }
        let width = if start_s.starts_with('0') {
            start_s.len()
        } else {
            0
        };
        matches.push((full.start(), full.end(), start_n, end_n, width));
    }

    if matches.is_empty() {
        return vec![url.to_string()];
    }

    let mut literals = Vec::with_capacity(matches.len() + 1);
    let mut token_lists = Vec::with_capacity(matches.len());
    let mut pos = 0usize;
    for (ms, me, start_n, end_n, width) in matches {
        literals.push(&url[pos..ms]);
        let mut tokens = Vec::with_capacity(end_n - start_n + 1);
        for num in start_n..=end_n {
            if width > 0 {
                tokens.push(format!("{num:0>width$}"));
            } else {
                tokens.push(num.to_string());
            }
        }
        token_lists.push(tokens);
        pos = me;
    }
    literals.push(&url[pos..]);

    // Iterative Cartesian product
    let mut acc: Vec<String> = vec![literals[0].to_string()];
    for (idx, tokens) in token_lists.iter().enumerate() {
        let suffix = literals[idx + 1];
        let mut next = Vec::with_capacity(acc.len() * tokens.len());
        for prefix in &acc {
            for tok in tokens {
                let mut s = String::with_capacity(prefix.len() + tok.len() + suffix.len());
                s.push_str(prefix);
                s.push_str(tok);
                s.push_str(suffix);
                next.push(s);
            }
        }
        acc = next;
    }
    acc
}

/// Extract, Base64-decode, de-obfuscate (`hxxps`->`https`), expand `[01-10]` ranges (never inside
/// `magnet:` or `data:`), skip malformed bracketed URLs safely, and deduplicate preserving order.
pub fn extract_urls(raw_text: &str) -> Vec<String> {
    if raw_text.is_empty() {
        return Vec::new();
    }
    let enriched = decode_base64_urls(raw_text);
    let mut seen = HashSet::new();
    let mut urls = Vec::new();

    for m in url_regex().find_iter(&enriched) {
        let mut cleaned = m
            .as_str()
            .trim_end_matches(['.', ',', ';', ':', '!', '?', '"', '\''])
            .to_string();
        while cleaned.ends_with(')') && cleaned.matches('(').count() < cleaned.matches(')').count()
        {
            cleaned.pop();
            cleaned = cleaned
                .trim_end_matches(['.', ',', ';', ':', '!', '?', '"', '\''])
                .to_string();
        }
        while cleaned.ends_with(']') && cleaned.matches('[').count() < cleaned.matches(']').count()
        {
            cleaned.pop();
            cleaned = cleaned
                .trim_end_matches(['.', ',', ';', ':', '!', '?', '"', '\''])
                .to_string();
        }

        let lower = cleaned.to_ascii_lowercase();
        if lower.starts_with("hxxp://") {
            cleaned = format!("http://{}", &cleaned[7..]);
        } else if lower.starts_with("hxxps://") {
            cleaned = format!("https://{}", &cleaned[8..]);
        }
        let lower = cleaned.to_ascii_lowercase();

        // Never expand [01-10] bracket patterns inside magnet: or data: URIs
        if lower.starts_with("data:") || lower.starts_with("magnet:") {
            if seen.insert(cleaned.clone()) {
                urls.push(cleaned);
            }
            continue;
        }

        for expanded in expand_url_pattern(&cleaned, 200) {
            if seen.contains(&expanded) {
                continue;
            }
            let Ok(parsed) = Url::parse(&expanded) else {
                continue;
            };
            if matches!(parsed.scheme(), "http" | "https" | "ftp" | "ftps")
                && parsed.host_str().is_some_and(|h| !h.is_empty())
            {
                seen.insert(expanded.clone());
                urls.push(expanded);
            }
        }
    }
    urls
}

/// Transform common cloud/code share URLs into direct download URLs.
pub fn normalize_share_url(raw_url: &str) -> String {
    static GDRIVE_FILE_RE: OnceLock<Regex> = OnceLock::new();
    static VALID_ID_RE: OnceLock<Regex> = OnceLock::new();
    static PD_RE: OnceLock<Regex> = OnceLock::new();

    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    let host = parsed
        .host_str()
        .map(normalize_host_dots)
        .unwrap_or_default();
    let path = parsed.path().to_string();

    if matches!(host.as_str(), "github.com" | "www.github.com") {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() >= 5 && parts[2] == "blob" {
            let (owner, repo, git_ref) = (parts[0], parts[1], parts[3]);
            let rest = parts[4..].join("/");
            return format!("https://raw.githubusercontent.com/{owner}/{repo}/{git_ref}/{rest}");
        }
    }

    if matches!(host.as_str(), "drive.google.com" | "docs.google.com")
        && !path.contains("/folders/")
    {
        let file_re =
            GDRIVE_FILE_RE.get_or_init(|| Regex::new(r"/file/d/([a-zA-Z0-9_-]+)").unwrap());
        let valid_re = VALID_ID_RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_-]+$").unwrap());
        let fid = file_re
            .captures(&path)
            .map(|c| c[1].to_string())
            .or_else(|| {
                parsed
                    .query_pairs()
                    .find(|(k, _)| k == "id")
                    .map(|(_, v)| v.into_owned())
            });
        if let Some(id) = fid.filter(|s| valid_re.is_match(s)) {
            return format!(
                "https://drive.usercontent.google.com/download?id={id}&export=download&confirm=t"
            );
        }
    }

    if host_matches_domain(&host, "dropbox.com")
        && (path.contains("/s/") || path.contains("/scl/fi/"))
    {
        let mut pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .filter(|(k, _)| k != "dl")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        pairs.push(("dl".into(), "1".into()));
        {
            let mut qp = parsed.query_pairs_mut();
            qp.clear();
            for (k, v) in pairs {
                qp.append_pair(&k, &v);
            }
        }
        return parsed.to_string();
    }

    if matches!(host.as_str(), "pixeldrain.com" | "www.pixeldrain.com") {
        let pd_re = PD_RE.get_or_init(|| Regex::new(r"^/u/([a-zA-Z0-9_-]+)$").unwrap());
        if let Some(c) = pd_re.captures(&path) {
            return format!("https://pixeldrain.com/api/file/{}?download", &c[1]);
        }
    }

    if matches!(host.as_str(), "huggingface.co" | "www.huggingface.co") && path.contains("/blob/") {
        return raw_url.replacen("/blob/", "/resolve/", 1);
    }

    if host == "onedrive.live.com"
        && !parsed
            .query_pairs()
            .any(|(k, _)| k.eq_ignore_ascii_case("download"))
    {
        parsed.query_pairs_mut().append_pair("download", "1");
        return parsed.to_string();
    }

    raw_url.to_string()
}

// ── Redirect Unwrapping & AdF.ly `ysmm` Decoder ────────────────────────────────────────────

pub fn is_ad_shortener_host(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let norm = normalize_host_dots(host);
    AD_SHORTENER_DOMAINS
        .iter()
        .any(|dom| host_matches_domain(&norm, dom))
}

fn is_plain_shortener_host(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let norm = normalize_host_dots(host);
    PLAIN_SHORTENER_DOMAINS
        .iter()
        .any(|dom| host_matches_domain(&norm, dom))
}

fn is_http_url(raw: &str) -> bool {
    Url::parse(raw.trim())
        .map(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        .unwrap_or(false)
}

/// Decode an AdF.ly `var ysmm = '...'` obfuscated redirect string into the destination HTTP(S) URL.
pub fn decode_adfly_ysmm(ysmm: &str) -> Option<String> {
    let chars: Vec<char> = ysmm.chars().collect();
    if chars.len() < 6 {
        return None;
    }
    let mut joined: Vec<char> = Vec::with_capacity(chars.len());
    for (idx, &ch) in chars.iter().enumerate() {
        if idx % 2 == 0 {
            joined.push(ch);
        }
    }
    for (idx, &ch) in chars.iter().enumerate().rev() {
        if idx % 2 == 1 {
            joined.push(ch);
        }
    }

    let mut i = 0usize;
    while i < joined.len() {
        if let Some(d1) = joined[i].to_digit(10) {
            let mut j = i + 1;
            while j < joined.len() {
                if let Some(d2) = joined[j].to_digit(10) {
                    let s = d1 ^ d2;
                    if s < 10
                        && let Some(c) = char::from_digit(s, 10)
                    {
                        joined[i] = c;
                    }
                    i = j;
                    break;
                }
                j += 1;
            }
        }
        i += 1;
    }

    let b64_str: String = joined.into_iter().collect();
    let pad_len = (4 - (b64_str.len() % 4)) % 4;
    let padded = format!("{b64_str}{}", "=".repeat(pad_len));
    let raw = B64_STD.decode(padded.as_bytes()).ok()?;
    if raw.len() <= 32 {
        return None;
    }
    let candidate = String::from_utf8_lossy(&raw[16..raw.len() - 16])
        .trim()
        .to_string();
    if is_http_url(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

fn should_check_query_redirect(raw_url: &str) -> bool {
    static PATH_RE: OnceLock<Regex> = OnceLock::new();
    if is_ad_shortener_host(raw_url) {
        return false;
    }
    if is_plain_shortener_host(raw_url) {
        return true;
    }
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let host = parsed
        .host_str()
        .map(normalize_host_dots)
        .unwrap_or_default();
    if KNOWN_QUERY_REDIRECT_HOSTS.contains(&host.as_str()) {
        return true;
    }
    if matches!(host.as_str(), "www.google.com" | "google.com")
        && parsed.path().trim_end_matches('/') == "/url"
    {
        return true;
    }
    if is_file_host(raw_url) || is_media_host(raw_url) || is_direct_extension(raw_url) {
        return false;
    }
    let path_re = PATH_RE.get_or_init(|| {
        Regex::new(r"(?i)^/(?:url|redirect|out|go|away|l\.php|linkfilter|redir)(?:/|$)").unwrap()
    });
    path_re.is_match(parsed.path())
}

fn starts_with_http_scheme(s: &str) -> bool {
    s.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || s.get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

fn extract_static_query_redirect(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url).ok()?;
    let host = parsed
        .host_str()
        .map(normalize_host_dots)
        .unwrap_or_default();
    let is_google_url = matches!(host.as_str(), "www.google.com" | "google.com")
        && parsed.path().trim_end_matches('/') == "/url";
    let keys: &[&str] = if is_google_url {
        &["q", "url", "u", "r", "target", "dest", "redirect", "to"]
    } else {
        &["url", "u", "r", "target", "dest", "redirect", "to"]
    };

    for &key in keys {
        for (qk, qv) in parsed.query_pairs() {
            if qk != key {
                continue;
            }
            let raw_val = qv.trim();
            let val = if starts_with_http_scheme(raw_val)
                || raw_val.starts_with("aHR0cHM6")
                || raw_val.starts_with("aHR0cDov")
            {
                raw_val.to_string()
            } else {
                percent_decode_str(raw_val)
                    .decode_utf8_lossy()
                    .trim()
                    .to_string()
            };
            if starts_with_http_scheme(&val) {
                return Some(val);
            }
            if val.starts_with("aHR0cHM6") || val.starts_with("aHR0cDov") {
                let pad_len = (4 - (val.len() % 4)) % 4;
                let padded = format!("{val}{}", "=".repeat(pad_len));
                if let Ok(bytes) = B64_STD.decode(padded.as_bytes()) {
                    let dec = String::from_utf8_lossy(&bytes).trim().to_string();
                    if starts_with_http_scheme(&dec) {
                        return Some(dec);
                    }
                }
            }
        }
    }
    None
}

/// Offline-unwrap static query redirectors (`l.facebook.com/l.php?u=`, `google.com/url?q=`,
/// `out.reddit.com`, Base64 query targets) without network I/O, blocking remote -> internal SSRF.
pub fn unwrap_static_redirects(raw_url: &str) -> String {
    unwrap_static_redirects_checked(raw_url).unwrap_or_else(|_| raw_url.to_string())
}

/// Offline-unwrap static query redirectors, returning `Err(ResolverError::BlockedInternal)` if a
/// remote link attempts to redirect to a loopback/internal address.
pub fn unwrap_static_redirects_checked(raw_url: &str) -> Result<String, ResolverError> {
    let mut current = raw_url.to_string();
    for _ in 0..8 {
        let low = current.to_ascii_lowercase();
        if (!low.starts_with("http://") && !low.starts_with("https://"))
            || !should_check_query_redirect(&current)
        {
            break;
        }
        let Some(q_next) = extract_static_query_redirect(&current) else {
            break;
        };
        if q_next == current {
            break;
        }
        if is_remote_to_internal(&current, &q_next) {
            return Err(ResolverError::BlockedInternal(
                "Blocked redirect from a remote URL to a loopback or internal network address"
                    .into(),
            ));
        }
        current = q_next;
    }
    Ok(current)
}

/// Resolve chained plain & ad shorteners (`bit.ly`, `t.co`, `adf.ly` `var ysmm`, `<meta refresh>`)
/// with SSRF & Always-Proxy fail-closed guards. Returns `(final_url, needs_interactive_capture)`.
pub async fn unwrap_redirect_chain(
    url: &str,
    ctx: &ResolverContext,
) -> Result<(String, bool), ResolverError> {
    static YSMM_RE: OnceLock<Regex> = OnceLock::new();
    static META_RE: OnceLock<Regex> = OnceLock::new();

    let mut current = url.to_string();
    let mut visited = HashSet::new();
    let mut client_opt: Option<wreq::Client> = None;
    let mut jar = build_initial_jar(ctx, url);
    let mut base_hdrs = HashMap::new();
    base_hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());

    for _ in 0..8 {
        if !visited.insert(current.clone()) {
            break;
        }

        if should_check_query_redirect(&current)
            && let Some(q_next) = extract_static_query_redirect(&current)
            && q_next != current
        {
            if is_remote_to_internal(&current, &q_next) {
                return Err(ResolverError::BlockedInternal(
                    "Blocked redirect from a remote URL to a loopback or internal network address"
                        .into(),
                ));
            }
            current = q_next;
            continue;
        }

        let is_ad = is_ad_shortener_host(&current);
        let is_plain = is_plain_shortener_host(&current);
        if !is_ad && !is_plain {
            break;
        }

        if ctx.check_proxy_required(&current) {
            return Err(ResolverError::ProxyRequired(
                "Always-Proxy mode blocked this redirect hop because no proxy route is active."
                    .into(),
            ));
        }

        let client = match client_opt {
            Some(ref c) => c,
            None => {
                let c = build_resolver_client(&current, ctx, 10)?;
                client_opt = Some(c);
                client_opt.as_ref().unwrap()
            }
        };

        match send_get_single(client, url, &current, &base_hdrs, ctx, &mut jar).await {
            Ok(r) => {
                let status = r.status().as_u16();
                if (300..400).contains(&status)
                    && let Some(loc) = r
                        .headers()
                        .get(http::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                    && let Some(nxt) = resolve_relative_url(&current, loc)
                {
                    if !is_http_url(&nxt) {
                        break;
                    }
                    if is_remote_to_internal(&current, &nxt) {
                        return Err(ResolverError::BlockedInternal(
                            "Blocked redirect from a remote URL to a loopback or internal network address".into(),
                        ));
                    }
                    if nxt != current {
                        current = nxt;
                        continue;
                    }
                }
                let ctype = r
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if ctype.contains("html")
                    && let Ok(body) = try_read_bounded_text(r, 2 * 1024 * 1024).await
                {
                    if is_ad {
                        let ysmm_re = YSMM_RE.get_or_init(|| {
                            Regex::new(r#"var\s+ysmm\s*=\s*['"]([^'"]+)['"]"#).unwrap()
                        });
                        if let Some(caps) = ysmm_re.captures(&body)
                            && let Some(dec) = decode_adfly_ysmm(&caps[1])
                            && is_http_url(&dec)
                            && dec != current
                        {
                            if is_remote_to_internal(&current, &dec) {
                                return Err(ResolverError::BlockedInternal(
                                    "Blocked redirect from a remote URL to a loopback or internal network address".into(),
                                ));
                            }
                            current = dec;
                            continue;
                        }
                    }
                    if is_plain {
                        let meta_re = META_RE.get_or_init(|| {
                            Regex::new(
                                r#"(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*url\s*=\s*([^"'\s>]+)"#,
                            )
                            .unwrap()
                        });
                        if let Some(caps) = meta_re.captures(&body) {
                            let raw_nxt = html_unescape(caps[1].trim());
                            if let Some(nxt) = resolve_relative_url(&current, &raw_nxt)
                                && is_http_url(&nxt)
                                && nxt != current
                            {
                                if is_remote_to_internal(&current, &nxt) {
                                    return Err(ResolverError::BlockedInternal(
                                        "Blocked redirect from a remote URL to a loopback or internal network address".into(),
                                    ));
                                }
                                current = nxt;
                                continue;
                            }
                        }
                    }
                }
            }
            Err(e @ ResolverError::BlockedInternal(_)) => return Err(e),
            Err(e @ ResolverError::ProxyRequired(_)) => return Err(e),
            Err(_) => {}
        }

        if is_ad {
            return Ok((current, true));
        }
        break;
    }

    let needs_capture = is_ad_shortener_host(&current);
    Ok((current, needs_capture))
}

// ── Host Classification & Speed Tiers ──────────────────────────────────────────────────────

/// Return true if `url` belongs to one of the 21 known video/audio streaming platforms.
pub fn is_media_host(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let norm = normalize_host_dots(host);
    KNOWN_MEDIA_HOSTS
        .iter()
        .any(|dom| host_matches_domain(&norm, dom))
}

/// Classify a URL/engine into `(sort_rank, speed_tier)`:
/// `(0, "debrid")`, `(1, "fast")`, `(2, "standard")`, `(3, "throttled")`.
pub fn classify_host_speed(raw_url: &str, is_debrid: bool, engine: &str) -> (u8, &'static str) {
    if is_debrid {
        return (0, "debrid");
    }
    if matches!(engine, "torrent" | "ytdlp") {
        return (1, "fast");
    }
    if let Ok(parsed) = Url::parse(raw_url)
        && let Some(host) = parsed.host_str()
    {
        let norm = normalize_host_dots(host);
        if FAST_FREE_HOSTS
            .iter()
            .any(|tok| host_matches_domain(&norm, tok))
            || is_bunkr_or_cyberdrop(&norm)
            || is_viking_mirror(&norm)
        {
            return (1, "fast");
        }
    }
    if is_debrid_only_host(raw_url) {
        return (3, "throttled");
    }
    (2, "standard")
}

// ── Media Stream Catalog & Bidirectional Selection Sync ────────────────────────────────────

fn normalize_vcodec(raw: &str) -> String {
    let v = raw.trim().to_ascii_lowercase();
    if v.starts_with("av01") {
        return "av01".into();
    }
    if v.starts_with("vp9") || v.starts_with("vp09") {
        return "vp9".into();
    }
    if v.starts_with("avc1") || v.starts_with("h264") {
        return "avc1".into();
    }
    if v.starts_with("hev1")
        || v.starts_with("hvc1")
        || v.starts_with("hevc")
        || v.starts_with("h265")
    {
        return "hevc".into();
    }
    let short = v.split('.').next().unwrap_or("");
    if short.is_empty() {
        "unknown".into()
    } else {
        short.to_string()
    }
}

fn infer_format_height(f: &Value) -> u32 {
    static RES_RE: OnceLock<Regex> = OnceLock::new();
    if let Some(h) = f.get("height").and_then(Value::as_u64).filter(|&h| h > 0) {
        return h.min(u32::MAX as u64) as u32;
    }
    let re = RES_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\d+x(\d{3,4})\b|(?:^|[^0-9])(\d{3,4})p(?:\d{2,3})?\b)").unwrap()
    });
    for key in ["resolution", "format_note"] {
        if let Some(s) = f.get(key).and_then(Value::as_str)
            && let Some(c) = re.captures(s)
            && let Some(m) = c.get(1).or_else(|| c.get(2))
            && let Ok(h) = m.as_str().parse::<u32>()
            && h > 0
        {
            return h;
        }
    }
    0
}

fn format_size_bytes(f: &Value, duration: u64) -> u64 {
    if let Some(sz) = f.get("filesize").and_then(Value::as_u64).filter(|&v| v > 0) {
        return sz;
    }
    if let Some(sz) = f
        .get("filesize_approx")
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
    {
        return sz;
    }
    let tbr = f.get("tbr").and_then(Value::as_f64).unwrap_or(0.0);
    if tbr > 0.0 && duration > 0 {
        return ((tbr * 1000.0 / 8.0) * duration as f64) as u64;
    }
    0
}

fn json_duration_secs(v: &Value) -> u64 {
    if let Some(u) = v.as_u64() {
        return u;
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f >= 0.0
    {
        return f.round() as u64;
    }
    0
}

/// Normalize a `yt-dlp` JSON info payload into deduplicated `(media_streams, audio_streams)`.
pub fn extract_media_catalog(info: &Value) -> (Vec<MediaStreamInfo>, Vec<MediaStreamInfo>) {
    let Some(formats) = info.get("formats").and_then(Value::as_array) else {
        return (Vec::new(), Vec::new());
    };
    let duration = info.get("duration").map(json_duration_secs).unwrap_or(0);
    let is_live = info
        .get("is_live")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let has_direct_video = formats.iter().any(|f| {
        let proto = f
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let vc = f.get("vcodec").and_then(Value::as_str).unwrap_or("");
        !proto.contains("m3u8") && vc != "none" && vc != "images" && infer_format_height(f) > 0
    });

    type VideoKey = (String, u32, u32, String);
    type VideoScore = (u8, u8, u8, u8, u32);
    let mut best_video: HashMap<VideoKey, (VideoScore, MediaStreamInfo)> = HashMap::new();
    let mut audio_scored: Vec<((u8, u8, u32), MediaStreamInfo)> = Vec::new();

    for f in formats {
        let ext = f
            .get("ext")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut vc_raw = f.get("vcodec").and_then(Value::as_str);
        let mut ac_raw = f.get("acodec").and_then(Value::as_str);
        if ext == "mhtml" || vc_raw == Some("images") {
            continue;
        }
        let height = infer_format_height(f);
        if vc_raw.is_none() && ac_raw.is_none() && height > 0 {
            vc_raw = Some("avc1");
            ac_raw = Some("mp4a");
        }
        let has_video = vc_raw.is_some_and(|v| !v.is_empty() && v != "none") && height > 0;
        let has_audio = ac_raw.is_some_and(|a| !a.is_empty() && a != "none");
        if !has_video && !has_audio {
            continue;
        }

        let mut fid = f
            .get("format_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if fid.is_empty() {
            fid = if has_video {
                format!("v{height}")
            } else {
                "audio".into()
            };
        }

        let proto = f
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let note = f
            .get("format_note")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_hls = proto.contains("m3u8");
        if !is_live && has_direct_video && is_hls && has_video {
            continue;
        }
        let score_untested = u8::from(!(!is_live && note.contains("untested") && is_hls));
        let is_direct_https = !is_hls;

        if has_video {
            let fps = f.get("fps").and_then(Value::as_f64).unwrap_or(30.0).round() as u32;
            let vcodec = normalize_vcodec(vc_raw.unwrap_or(""));
            let acodec = ac_raw.unwrap_or("none").to_string();
            let tbr_kbps = f
                .get("vbr")
                .or_else(|| f.get("tbr"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0)
                .round() as u32;
            let has_exact_sz = f
                .get("filesize")
                .and_then(Value::as_u64)
                .is_some_and(|s| s > 0);
            let filesize = if is_live {
                0
            } else {
                format_size_bytes(f, duration)
            };
            let score: VideoScore = (
                score_untested,
                u8::from(is_direct_https),
                u8::from(!has_audio),
                u8::from(has_exact_sz),
                tbr_kbps,
            );
            let stream_ext = if ext.is_empty() { "mp4".into() } else { ext };
            let entry = MediaStreamInfo {
                format_id: fid,
                ext: stream_ext.clone(),
                height,
                fps,
                vcodec: vcodec.clone(),
                acodec,
                filesize,
                tbr_kbps,
                is_direct_https,
                has_audio,
                has_video: true,
            };
            let key = (stream_ext, height, fps, vcodec);
            match best_video.get(&key) {
                Some((prev_score, _)) if *prev_score >= score => {}
                _ => {
                    best_video.insert(key, (score, entry));
                }
            }
        } else if has_audio {
            let ac_str = ac_raw.unwrap_or("unknown");
            if ac_str == "unknown" && is_hls {
                continue;
            }
            let abr = f
                .get("abr")
                .or_else(|| f.get("tbr"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0)
                .round() as u32;
            let filesize = if is_live {
                0
            } else {
                format_size_bytes(f, duration)
            };
            let stream_ext = if ext.is_empty() { "m4a".into() } else { ext };
            let entry = MediaStreamInfo {
                format_id: fid,
                ext: stream_ext,
                height: 0,
                fps: 0,
                vcodec: "none".into(),
                acodec: ac_str.to_string(),
                filesize,
                tbr_kbps: abr,
                is_direct_https,
                has_audio: true,
                has_video: false,
            };
            audio_scored.push(((score_untested, u8::from(is_direct_https), abr), entry));
        }
    }

    let mut media_streams: Vec<MediaStreamInfo> =
        best_video.into_values().map(|(_, s)| s).collect();
    media_streams.sort_by_key(|a| std::cmp::Reverse((a.height, a.fps, a.tbr_kbps)));

    audio_scored.sort_by_key(|b| std::cmp::Reverse(b.0));
    let audio_streams: Vec<MediaStreamInfo> = audio_scored.into_iter().map(|(_, s)| s).collect();

    (media_streams, audio_streams)
}

fn match_tier_streams<'a>(
    streams: &'a [MediaStreamInfo],
    tier_id: &str,
) -> Vec<&'a MediaStreamInfo> {
    if streams.is_empty() {
        return Vec::new();
    }
    if tier_id == "best" {
        let max_h = streams.iter().map(|s| s.height).max().unwrap_or(0);
        return streams
            .iter()
            .filter(|s| s.height >= max_h.saturating_sub(20))
            .collect();
    }
    let Some((lo, hi)) = tier_band(tier_id) else {
        return Vec::new();
    };
    streams
        .iter()
        .filter(|s| s.height >= lo && s.height <= hi)
        .collect()
}

fn pick_audio_for_container<'a>(
    audio_streams: &'a [MediaStreamInfo],
    container: &str,
) -> Option<&'a MediaStreamInfo> {
    if audio_streams.is_empty() {
        return None;
    }
    if container == "mp4" {
        if let Some(a) = audio_streams
            .iter()
            .find(|a| a.ext == "m4a" || a.ext == "mp4")
        {
            return Some(a);
        }
    } else if container == "webm"
        && let Some(a) = audio_streams.iter().find(|a| a.ext == "webm")
    {
        return Some(a);
    }
    audio_streams.first()
}

/// Safely swap only known media extensions without mangling dotted titles or exceeding 215 UTF-8 bytes.
pub fn replace_media_ext(filename: &str, ext: &str) -> String {
    let clean = sanitize_filename(filename);
    let lower = clean.to_ascii_lowercase();
    let stem = MEDIA_EXTS
        .iter()
        .find(|&&mext| lower.ends_with(mext) && clean.len() > mext.len())
        .map(|mext| &clean[..clean.len() - mext.len()])
        .unwrap_or(clean.as_str());

    let max_stem_bytes = 215usize.saturating_sub(ext.len()).max(16);
    let truncated_stem = if stem.len() > max_stem_bytes {
        let mut end = max_stem_bytes;
        while end > 0 && !stem.is_char_boundary(end) {
            end -= 1;
        }
        let trimmed = stem[..end].trim_end_matches([' ', '.']);
        if trimmed.is_empty() { "media" } else { trimmed }
    } else {
        stem
    };
    format!("{truncated_stem}{ext}")
}

/// Recompute available containers, resolutions, codecs, size, bitrate, filename, and `yt-dlp`
/// format selector for a `GrabbedItem` with bidirectional Container <-> Resolution <-> Codec sync.
pub fn resolve_grabbed_media_selection(item: &mut GrabbedItem, changed_field: &str) {
    if item.engine != "ytdlp" {
        return;
    }

    let duration = item.duration;
    let is_live = item.is_live;

    // Collect available container extensions in priority order
    let mut present_exts: Vec<String> = Vec::new();
    for preferred in ["mp4", "webm", "mkv"] {
        if item.media_streams.iter().any(|s| s.ext == preferred) {
            present_exts.push(preferred.to_string());
        }
    }
    for s in &item.media_streams {
        if !present_exts.contains(&s.ext) {
            present_exts.push(s.ext.clone());
        }
    }

    let avail_containers: Vec<String> = if present_exts.len() > 1 {
        let mut v = vec!["auto".to_string()];
        v.extend(present_exts.iter().cloned());
        v
    } else if present_exts.len() == 1 {
        vec![present_exts[0].clone()]
    } else {
        Vec::new()
    };

    if !avail_containers.is_empty() && !avail_containers.contains(&item.selected_container) {
        item.selected_container = avail_containers[0].clone();
    }

    // Bidirectional sync: when user picks a Codec first (e.g. vp9), align Container if incompatible
    if changed_field == "codec"
        && !item.selected_codec.is_empty()
        && item.selected_codec != "auto"
        && !item.media_streams.is_empty()
        && !matches!(item.selected_format.as_str(), "audio_mp3" | "audio_flac")
    {
        let mut all_r = match_tier_streams(&item.media_streams, &item.selected_format);
        if all_r.is_empty() {
            all_r = match_tier_streams(&item.media_streams, "best");
        }
        let matching_exts: Vec<String> = present_exts
            .iter()
            .filter(|e| {
                all_r
                    .iter()
                    .any(|s| s.ext == **e && s.vcodec == item.selected_codec)
            })
            .cloned()
            .collect();
        if !matching_exts.is_empty()
            && ((item.selected_container == "auto" && matching_exts.len() == 1)
                || (item.selected_container != "auto"
                    && !matching_exts.contains(&item.selected_container)))
        {
            item.selected_container = matching_exts[0].clone();
        }
    }

    // Pure audio-only platforms (SoundCloud, Bandcamp, podcasts)
    if item.media_streams.is_empty() && !item.audio_streams.is_empty() {
        let best_a = item.audio_streams[0].clone();
        let raw_ext = best_a.ext.trim_start_matches('.').to_ascii_lowercase();
        let native_ext = match raw_ext.as_str() {
            "mp3" | "flac" | "m4a" | "opus" | "ogg" | "wav" | "aac" => raw_ext,
            _ => "m4a".into(),
        };
        item.category = "audio".into();
        item.available_containers.clear();
        item.available_codecs.clear();
        item.formats = vec!["best".into(), "audio_mp3".into(), "audio_flac".into()];
        if !matches!(
            item.selected_format.as_str(),
            "best" | "audio_mp3" | "audio_flac"
        ) {
            item.selected_format = "best".into();
        }
        if item.selected_format == "best" {
            item.filename = replace_media_ext(&item.filename, &format!(".{native_ext}"));
            item.bitrate_kbps = best_a.tbr_kbps;
            item.fps = 0;
            item.size_bytes = if is_live { 0 } else { best_a.filesize };
            item.size_estimated = !is_live && item.size_bytes == 0;
            item.resolved_format_spec = if !best_a.format_id.is_empty() {
                format!("{}/bestaudio/best", best_a.format_id)
            } else {
                "bestaudio/best".into()
            };
            return;
        }
    }

    let pool_c: Vec<MediaStreamInfo> =
        if avail_containers.is_empty() || item.selected_container == "auto" {
            item.media_streams.clone()
        } else {
            item.media_streams
                .iter()
                .filter(|s| s.ext == item.selected_container)
                .cloned()
                .collect()
        };

    // Update available resolution tiers
    if !item.media_streams.is_empty() {
        let mut formats_out = Vec::new();
        for &(tid, band, always_show) in RESOLUTION_TIERS {
            let present_any =
                band.is_none() || !match_tier_streams(&item.media_streams, tid).is_empty();
            if !always_show && !present_any {
                continue;
            }
            let avail_in_pool = if tid == "best" {
                !pool_c.is_empty()
            } else {
                !match_tier_streams(&pool_c, tid).is_empty()
            };
            if avail_in_pool || tid == "best" {
                formats_out.push(tid.to_string());
            }
        }
        formats_out.push("audio_mp3".into());
        formats_out.push("audio_flac".into());
        item.formats = formats_out;

        if !item.formats.contains(&item.selected_format) {
            item.selected_format = "best".into();
        }
    }

    // Audio-only preset handling
    if matches!(item.selected_format.as_str(), "audio_mp3" | "audio_flac") {
        item.category = "audio".into();
        item.available_containers.clear();
        item.available_codecs.clear();
        let ext_target = if item.selected_format == "audio_mp3" {
            ".mp3"
        } else {
            ".flac"
        };
        item.filename = replace_media_ext(&item.filename, ext_target);
        let best_a = item.audio_streams.first();
        if item.selected_format == "audio_mp3" {
            item.bitrate_kbps = 320;
            item.fps = 0;
            item.size_bytes = if is_live {
                0
            } else if duration > 0 {
                duration.saturating_mul(320_000) / 8
            } else {
                best_a.map(|a| a.filesize).unwrap_or(0)
            };
            item.size_estimated = !is_live && item.size_bytes > 0;
        } else {
            item.bitrate_kbps = 850;
            item.fps = 0;
            if is_live {
                item.size_bytes = 0;
                item.size_estimated = false;
            } else if let Some(a) = best_a.filter(|a| a.filesize > 0) {
                item.size_bytes = (a.filesize as f64 * 5.5) as u64;
                item.size_estimated = true;
            } else if duration > 0 {
                item.size_bytes = duration.saturating_mul(850_000) / 8;
                item.size_estimated = true;
            } else {
                item.size_bytes = 0;
                item.size_estimated = false;
            }
        }
        item.resolved_format_spec = "bestaudio/best".into();
        return;
    }

    // Video handling
    item.category = "video".into();
    item.available_containers = avail_containers;

    if pool_c.is_empty() {
        if let Some(&sz) = item.size_by_format.get(&item.selected_format)
            && sz > 0
        {
            item.size_bytes = sz;
        }
        item.available_codecs.clear();
        item.resolved_format_spec.clear();
        return;
    }

    let mut pool_r = match_tier_streams(&pool_c, &item.selected_format);
    if pool_r.is_empty() {
        pool_r = match_tier_streams(&pool_c, "best");
    }

    // Available codecs strictly for this (container, resolution) slice
    let mut seen_codecs: Vec<String> = Vec::new();
    for s in &pool_r {
        if !seen_codecs.contains(&s.vcodec) {
            seen_codecs.push(s.vcodec.clone());
        }
    }
    seen_codecs.sort_by(|a, b| (codec_rank(a), a).cmp(&(codec_rank(b), b)));

    let avail_codecs: Vec<String> = if seen_codecs.len() > 1 {
        let mut v = vec!["auto".to_string()];
        v.extend(seen_codecs);
        v
    } else if seen_codecs.len() == 1 {
        vec![seen_codecs[0].clone()]
    } else {
        Vec::new()
    };

    item.available_codecs = avail_codecs.clone();
    if !avail_codecs.is_empty() && !avail_codecs.contains(&item.selected_codec) {
        item.selected_codec = avail_codecs[0].clone();
    }

    let pool_rc: Vec<&MediaStreamInfo> = if avail_codecs.is_empty() || item.selected_codec == "auto"
    {
        pool_r.clone()
    } else {
        let filtered: Vec<&MediaStreamInfo> = pool_r
            .iter()
            .copied()
            .filter(|s| s.vcodec == item.selected_codec)
            .collect();
        if filtered.is_empty() {
            pool_r
        } else {
            filtered
        }
    };

    let Some(win_v) = pool_rc
        .iter()
        .copied()
        .max_by_key(|s| (u8::from(s.is_direct_https), s.fps, s.tbr_kbps, s.height))
    else {
        return;
    };

    let pair_audio = if win_v.has_audio {
        None
    } else {
        pick_audio_for_container(&item.audio_streams, &win_v.ext)
    };

    item.fps = win_v.fps;
    item.bitrate_kbps = win_v
        .tbr_kbps
        .saturating_add(pair_audio.map(|a| a.tbr_kbps).unwrap_or(0));

    if is_live {
        item.size_bytes = 0;
        item.size_estimated = false;
    } else {
        let v_sz = win_v.filesize;
        let a_sz = pair_audio.map(|a| a.filesize).unwrap_or(0);
        item.size_bytes = v_sz.saturating_add(a_sz);
        item.size_estimated = v_sz == 0;
    }

    let out_ext = if is_live {
        ".ts".to_string()
    } else if matches!(item.selected_container.as_str(), "mp4" | "webm" | "mkv") {
        format!(".{}", item.selected_container)
    } else if win_v.ext == "webm" && pair_audio.is_none_or(|a| a.ext == "webm") {
        ".webm".to_string()
    } else {
        ".mp4".to_string()
    };
    item.filename = replace_media_ext(&item.filename, &out_ext);

    item.resolved_format_spec = if let Some(aud) = pair_audio {
        format!(
            "{}+{}/{}+bestaudio/best",
            win_v.format_id, aud.format_id, win_v.format_id
        )
    } else {
        format!("{}/best", win_v.format_id)
    };

    // Populate size_by_format map across displayed tiers
    let mut sizes = HashMap::new();
    for tid in &item.formats {
        if tid == "audio_mp3" {
            if duration > 0 {
                sizes.insert(tid.clone(), duration.saturating_mul(320_000) / 8);
            }
        } else if tid == "audio_flac" {
            if let Some(a) = item.audio_streams.first().filter(|a| a.filesize > 0) {
                sizes.insert(tid.clone(), (a.filesize as f64 * 5.5) as u64);
            } else if duration > 0 {
                sizes.insert(tid.clone(), duration.saturating_mul(850_000) / 8);
            }
        } else {
            let cands = match_tier_streams(&pool_c, tid);
            if let Some(bv) = cands.iter().copied().max_by_key(|s| (s.fps, s.tbr_kbps)) {
                let aud = if bv.has_audio {
                    None
                } else {
                    pick_audio_for_container(&item.audio_streams, &bv.ext)
                };
                sizes.insert(
                    tid.clone(),
                    bv.filesize
                        .saturating_add(aud.map(|a| a.filesize).unwrap_or(0)),
                );
            }
        }
    }
    if !sizes.is_empty() {
        item.size_by_format = sizes;
    }
}

/// Choose a safe, widely compatible thumbnail URL (`.jpg`/`.png` preferred, ytimg WebP->JPG normalized,
/// strictly `http(s)` non-internal SSRF-checked).
pub fn pick_thumbnail(info: &Value) -> String {
    static YT_ID_RE: OnceLock<Regex> = OnceLock::new();
    let is_web_url = |raw: &str| -> bool {
        let s = raw.trim();
        Url::parse(s)
            .map(|u| {
                matches!(u.scheme(), "http" | "https")
                    && u.host_str().is_some()
                    && !is_internal_url(s)
            })
            .unwrap_or(false)
    };

    if let Some(thumbs) = info.get("thumbnails").and_then(Value::as_array) {
        let best = thumbs
            .iter()
            .filter_map(|t| {
                let u = t.get("url").and_then(Value::as_str)?.trim();
                if !is_web_url(u) {
                    return None;
                }
                let low = u.to_ascii_lowercase();
                let is_raster = i32::from(
                    (low.contains(".jpg") || low.contains(".jpeg") || low.contains(".png"))
                        && !low.contains(".webp"),
                );
                let w = t
                    .get("width")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    .clamp(0, i32::MAX as i64) as i32;
                let ideal_range = i32::from((320..=1280).contains(&w));
                let w_score = if w <= 1280 { w } else { 1280 - (w / 100) };
                Some(((is_raster, ideal_range, w_score), u.to_string()))
            })
            .max_by_key(|(score, _)| *score);
        if let Some((_, u)) = best {
            return u;
        }
    }

    if let Some(raw_thumb) = info.get("thumbnail").and_then(Value::as_str) {
        let rt = raw_thumb.trim();
        if !rt.is_empty() && is_web_url(rt) {
            if let Some((_, rest)) = rt.split_once("i.ytimg.com/vi_webp/")
                && rt.ends_with(".webp")
                && let Some((vid_id, _)) = rest.split_once('/')
                && !vid_id.is_empty()
            {
                return format!("https://i.ytimg.com/vi/{vid_id}/hqdefault.jpg");
            }
            return rt.to_string();
        }
    }

    let vid = info.get("id").and_then(Value::as_str).unwrap_or("");
    let ie = info
        .get("ie_key")
        .or_else(|| info.get("extractor_key"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let yt_re = YT_ID_RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_-]{11}$").unwrap());
    if ie.contains("youtube") && yt_re.is_match(vid) {
        return format!("https://i.ytimg.com/vi/{vid}/hqdefault.jpg");
    }
    String::new()
}

fn apply_media_info(item: &mut GrabbedItem, info: &Value, default_quality: &str) {
    if info
        .get("formats")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        let (media_streams, audio_streams) = extract_media_catalog(info);
        item.media_streams = media_streams;
        item.audio_streams = audio_streams;
        item.selected_format = default_quality.to_string();
        resolve_grabbed_media_selection(item, "");
        return;
    }

    let duration = info.get("duration").map(json_duration_secs).unwrap_or(0);
    if duration > 0 {
        let mut sizes = HashMap::new();
        for &tier in DEFAULT_MEDIA_FORMATS {
            let sz = match tier {
                "audio_mp3" => duration.saturating_mul(320_000) / 8,
                "audio_flac" => duration.saturating_mul(850_000) / 8,
                other => duration.saturating_mul((typical_video_kbps(other) + 128) * 1000) / 8,
            };
            sizes.insert(tier.to_string(), sz);
        }
        if let Some(&chosen) = sizes.get(default_quality) {
            item.size_bytes = chosen;
        }
        item.size_by_format = sizes;
        item.size_estimated = true;
    }
}

// ── `yt-dlp` Subprocess Analyzer (Semaphore(3), Proxy Suppression, Cookie-less Fallback) ──

/// Maximum `yt-dlp` JSON stdout capture size (32 MiB).
const MAX_YTDLP_STDOUT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum `yt-dlp` stderr capture size (256 KiB).
const MAX_YTDLP_STDERR_BYTES: usize = 256 * 1024;
/// Maximum user `cookies.txt` size staged for `yt-dlp` (16 MiB).
const MAX_STAGED_COOKIES_BYTES: usize = 16 * 1024 * 1024;

struct TempYtdlpConfigGuard {
    path: Option<std::path::PathBuf>,
    staged_cookies_path: Option<std::path::PathBuf>,
}

impl TempYtdlpConfigGuard {
    fn write_private_temp_file(
        prefix: &str,
        ext: &str,
        bytes: &[u8],
    ) -> Result<std::path::PathBuf, String> {
        let path = env::temp_dir().join(format!(
            "{prefix}-{}-{}.{ext}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let write_res: std::io::Result<()> = (|| {
            use std::io::Write;
            #[cfg(unix)]
            let mut f = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?
            };
            #[cfg(not(unix))]
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            f.write_all(bytes)?;
            f.flush()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&path);
            return Err(format!("Failed writing temp yt-dlp file: {e}"));
        }
        aether_core::fs_io::enforce_private_permissions(&path, false);
        Ok(path)
    }

    fn create_proxy_config_file(proxy_url: &str) -> Result<std::path::PathBuf, String> {
        if proxy_url.contains('\n') || proxy_url.contains('\r') || proxy_url.contains('\0') {
            return Err("Invalid control character in proxy URL".into());
        }
        let escaped = proxy_url.replace('\'', "'\\''");
        let content = format!("--proxy '{escaped}'\n");
        Self::write_private_temp_file("aether-ytdlp-cfg", "conf", content.as_bytes())
    }

    fn stage_cookies_file(src_path: &Path) -> Result<std::path::PathBuf, String> {
        use std::io::Read;
        let open_path = aether_core::fs_io::win_long_fs_path(src_path);
        let file = std::fs::File::open(&open_path)
            .map_err(|e| format!("Failed reading cookies file: {e}"))?;
        let mut buf = Vec::new();
        file.take((MAX_STAGED_COOKIES_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed reading cookies file: {e}"))?;
        if buf.len() > MAX_STAGED_COOKIES_BYTES {
            return Err("Cookies file exceeds 16 MiB limit".into());
        }
        Self::write_private_temp_file("aether-ytdlp-cookies", "txt", &buf)
    }
}

impl Drop for TempYtdlpConfigGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = std::fs::remove_file(p);
        }
        if let Some(ref cp) = self.staged_cookies_path {
            let _ = std::fs::remove_file(cp);
        }
    }
}

fn firefox_fork_profile_roots(browser_id: &str) -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(roaming) = env::var("APPDATA") {
            let r = PathBuf::from(roaming);
            match browser_id {
                "librewolf" => {
                    out.push(r.join("librewolf"));
                    out.push(r.join("LibreWolf"));
                }
                "waterfox" => out.push(r.join("Waterfox")),
                _ => {}
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = env::var("HOME") {
            let app_sup = PathBuf::from(home)
                .join("Library")
                .join("Application Support");
            match browser_id {
                "librewolf" => {
                    out.push(app_sup.join("librewolf"));
                    out.push(app_sup.join("LibreWolf"));
                }
                "waterfox" => out.push(app_sup.join("Waterfox")),
                _ => {}
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(home_str) = env::var("HOME") {
            let home = PathBuf::from(home_str);
            let cfg = env::var("XDG_CONFIG_HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"));
            let var = home.join(".var").join("app");
            match browser_id {
                "librewolf" => {
                    out.push(cfg.join("librewolf").join("librewolf"));
                    out.push(
                        var.join("io.gitlab.librewolf-community")
                            .join("config")
                            .join("librewolf")
                            .join("librewolf"),
                    );
                    out.push(home.join(".librewolf"));
                    out.push(var.join("io.gitlab.librewolf-community").join(".librewolf"));
                }
                "waterfox" => {
                    out.push(home.join(".waterfox"));
                    out.push(var.join("net.waterfox.waterfox").join(".waterfox"));
                    out.push(cfg.join("waterfox"));
                }
                _ => {}
            }
        }
    }
    out
}

fn find_newest_firefox_profile_dir(roots: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    fn consider_dir(dir: &Path, best: &mut Option<(std::time::SystemTime, std::path::PathBuf)>) {
        let db = dir.join("cookies.sqlite");
        if let Ok(meta) = std::fs::metadata(&db)
            && meta.is_file()
        {
            let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            if best.as_ref().is_none_or(|(prev, _)| mtime > *prev) {
                *best = Some((mtime, dir.to_path_buf()));
            }
        }
    }

    fn scan_parent(parent: &Path, best: &mut Option<(std::time::SystemTime, std::path::PathBuf)>) {
        let Ok(rd) = std::fs::read_dir(parent) else {
            return;
        };
        for entry in rd.flatten() {
            let dir = entry.path();
            if dir.is_dir() {
                consider_dir(&dir, best);
            }
        }
    }

    let mut best: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        // Handle direct profile root, child profile dirs, and `<root>/Profiles/<profile>`.
        consider_dir(root, &mut best);
        scan_parent(root, &mut best);
        let profiles_sub = root.join("Profiles");
        if profiles_sub.is_dir() {
            scan_parent(&profiles_sub, &mut best);
        }
    }
    best.map(|(_, p)| p)
}

const ALLOWED_YTDLP_COOKIE_BROWSERS: &[&str] = &[
    "firefox",
    "chrome",
    "chromium",
    "brave",
    "edge",
    "opera",
    "vivaldi",
    "safari",
    "whale",
    "librewolf",
    "waterfox",
];

/// Map AetherDL's `cookies_browser` ID into a valid `yt-dlp --cookies-from-browser` value.
///
/// Validates against an explicit browser allowlist (rejecting `:`, `+`, `/`, `\`, or leading `-`),
/// maps Firefox forks (`librewolf`, `waterfox`) to `firefox:<profile_dir>` when a profile
/// directory containing `cookies.sqlite` is found, or returns `None`.
fn resolve_ytdlp_browser_arg_with_roots(
    browser_id: &str,
    fork_roots: &[std::path::PathBuf],
) -> Option<String> {
    let b = browser_id.trim().to_ascii_lowercase();
    if b.is_empty()
        || b == "none"
        || b == "file"
        || b.starts_with('-')
        || b.contains([':', '+', '/', '\\'])
        || !ALLOWED_YTDLP_COOKIE_BROWSERS.contains(&b.as_str())
    {
        return None;
    }
    match b.as_str() {
        "librewolf" | "waterfox" => find_newest_firefox_profile_dir(fork_roots)
            .map(|profile_dir| format!("firefox:{}", profile_dir.to_string_lossy())),
        _ => Some(b),
    }
}

fn resolve_ytdlp_browser_arg(browser_id: &str) -> Option<String> {
    let b = browser_id.trim().to_ascii_lowercase();
    match b.as_str() {
        "librewolf" | "waterfox" => {
            let roots = firefox_fork_profile_roots(&b);
            resolve_ytdlp_browser_arg_with_roots(&b, &roots)
        }
        _ => resolve_ytdlp_browser_arg_with_roots(&b, &[]),
    }
}

#[cfg(test)]
fn build_ytdlp_command(
    ytdlp_bin: &Path,
    url: &str,
    ctx: &ResolverContext,
    use_cookies: bool,
) -> Result<(tokio::process::Command, Option<TempYtdlpConfigGuard>), String> {
    build_ytdlp_command_with_proxy(ytdlp_bin, url, ctx, use_cookies, None)
}

fn build_ytdlp_command_with_proxy(
    ytdlp_bin: &Path,
    url: &str,
    ctx: &ResolverContext,
    use_cookies: bool,
    proxy_override: Option<&str>,
) -> Result<(tokio::process::Command, Option<TempYtdlpConfigGuard>), String> {
    let mut cmd = tokio::process::Command::new(ytdlp_bin);
    configure_async_background_command(&mut cmd);
    cmd.kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Always strip ambient proxy environment variables so yt-dlp never leaks traffic or bypasses routing
    for var in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ] {
        cmd.env_remove(var);
    }

    cmd.args([
        "--ignore-config",
        "--dump-single-json",
        "--flat-playlist",
        "--playlist-end",
        "150",
        "--no-warnings",
        "--quiet",
        "--socket-timeout",
        "30",
    ]);

    let is_loop = is_loopback_url(url);
    let validated_proxy =
        crate::resolve_validated_proxy(url, ctx.proxy_url.as_deref()).map_err(|_| {
            "Invalid proxy URL configured for yt-dlp (refusing fail-open direct fallback)"
                .to_string()
        })?;
    if ctx.check_proxy_required(url) {
        return Err(crate::ALWAYS_PROXY_BLOCK_MSG.to_string());
    }
    let effective_proxy = match proxy_override {
        Some(ov) if !ov.trim().is_empty() => Some(ov.to_string()),
        _ => validated_proxy,
    };
    let mut guard = TempYtdlpConfigGuard {
        path: None,
        staged_cookies_path: None,
    };
    if let Some(pu) = effective_proxy {
        let cfg_path = TempYtdlpConfigGuard::create_proxy_config_file(&pu)?;
        cmd.arg("--config-locations").arg(&cfg_path);
        guard.path = Some(cfg_path);
    } else {
        cmd.args(["--proxy", ""]);
        if !is_loop && let Some(ref la) = ctx.local_address {
            let clean = la.trim();
            if !clean.is_empty() {
                cmd.args(["--source-address", clean]);
            }
        }
    }

    if use_cookies {
        let cb = ctx.settings.cookies_browser.trim().to_ascii_lowercase();
        let cf = ctx.settings.cookies_file.trim();
        if cb == "file" && !cf.is_empty() {
            // Stage a 0o600 temp copy so yt-dlp NEVER overwrites/mutates the user's original cookies.txt!
            let staged = TempYtdlpConfigGuard::stage_cookies_file(Path::new(cf))?;
            cmd.arg("--cookies").arg(&staged);
            guard.staged_cookies_path = Some(staged);
        } else if let Some(browser_arg) = resolve_ytdlp_browser_arg(&cb) {
            cmd.args(["--cookies-from-browser", &browser_arg]);
        }
    }

    cmd.arg("--").arg(url);
    let guard_opt = if guard.path.is_some() || guard.staged_cookies_path.is_some() {
        Some(guard)
    } else {
        None
    };
    Ok((cmd, guard_opt))
}

async fn read_bounded_pipe<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    drain_excess: bool,
) -> std::io::Result<(Vec<u8>, bool)> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(max_bytes.min(16384));
    let mut chunk = [0u8; 8192];
    let mut exceeded = false;
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if !exceeded {
            let remaining = max_bytes.saturating_sub(buf.len());
            if n <= remaining {
                buf.extend_from_slice(&chunk[..n]);
            } else {
                buf.extend_from_slice(&chunk[..remaining]);
                exceeded = true;
                if !drain_excess {
                    break;
                }
            }
        }
    }
    Ok((buf, exceeded))
}

async fn run_ytdlp_json(
    ytdlp_bin: &Path,
    url: &str,
    ctx: &ResolverContext,
    use_cookies: bool,
) -> Result<Value, String> {
    let validated_proxy =
        crate::resolve_validated_proxy(url, ctx.proxy_url.as_deref()).map_err(|_| {
            "Invalid proxy URL configured for yt-dlp (refusing fail-open direct fallback)"
                .to_string()
        })?;
    if ctx.check_proxy_required(url) {
        return Err(crate::ALWAYS_PROXY_BLOCK_MSG.to_string());
    }

    // Relay authenticated socks5:// / socks5h:// proxies via loopback HTTP CONNECT so yt-dlp
    // and its underlying curl/urllib stacks reliably authenticate without leaking upstream creds.
    let mut _relay_guard: Option<aether_core::proxy::LocalSocksHttpRelay> = None;
    let mut proxy_override: Option<String> = None;
    if let Some(ref pu) = validated_proxy
        && let Ok(parsed) = Url::parse(pu)
        && matches!(parsed.scheme(), "socks5" | "socks5h")
        && (!parsed.username().is_empty() || parsed.password().is_some())
        && let Some(raw_host) = parsed.host_str()
    {
        let host = raw_host.trim_start_matches('[').trim_end_matches(']');
        let port = parsed.port_or_known_default().unwrap_or(1080);
        let user = percent_decode_str(parsed.username())
            .decode_utf8_lossy()
            .into_owned();
        let pass = percent_decode_str(parsed.password().unwrap_or(""))
            .decode_utf8_lossy()
            .into_owned();
        let relay =
            aether_core::proxy::LocalSocksHttpRelay::start(host.to_string(), port, user, pass)
                .await
                .map_err(|e| {
                    redact_err_for_ctx(
                        &format!("Failed starting local SOCKS5 relay for yt-dlp: {e}"),
                        ctx,
                    )
                })?;
        proxy_override = Some(relay.proxy_url.clone());
        _relay_guard = Some(relay);
    }

    let (mut cmd, _temp_guard) = build_ytdlp_command_with_proxy(
        ytdlp_bin,
        url,
        ctx,
        use_cookies,
        proxy_override.as_deref(),
    )?;

    let _permit = ytdlp_semaphore()
        .acquire()
        .await
        .map_err(|_| "yt-dlp concurrency limiter closed".to_string())?;

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch yt-dlp: {e}"))?;
    let child_pid = child.id();
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture yt-dlp stdout".to_string())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "Failed to capture yt-dlp stderr".to_string())?;

    struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            if let Some(h) = self.0.take() {
                h.abort();
            }
        }
    }

    let exec_fut = async {
        let mut stderr_guard = AbortOnDrop(Some(tokio::spawn(read_bounded_pipe(
            stderr_pipe,
            MAX_YTDLP_STDERR_BYTES,
            true,
        ))));
        let (stdout_bytes, stdout_exceeded) =
            read_bounded_pipe(stdout_pipe, MAX_YTDLP_STDOUT_BYTES, false)
                .await
                .map_err(|e| format!("Failed reading yt-dlp stdout: {e}"))?;
        if stdout_exceeded {
            drop(stderr_guard);
            if let Some(pid) = child_pid {
                kill_process_tree_async(pid).await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err("yt-dlp metadata output exceeded 32 MiB limit".to_string());
        }
        let stderr_handle = stderr_guard.0.take().expect("stderr handle present");
        let (stderr_bytes, _) = stderr_handle
            .await
            .map_err(|e| format!("Failed joining yt-dlp stderr reader: {e}"))?
            .map_err(|e| format!("Failed reading yt-dlp stderr: {e}"))?;
        let status = child
            .wait()
            .await
            .map_err(|e| format!("Failed waiting for yt-dlp: {e}"))?;
        Ok((status, stdout_bytes, stderr_bytes))
    };

    let (status, stdout_bytes, stderr_bytes) =
        match tokio::time::timeout(std::time::Duration::from_secs(45), exec_fut).await {
            Ok(res) => res?,
            Err(_) => {
                if let Some(pid) = child_pid {
                    kill_process_tree_async(pid).await;
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err("yt-dlp metadata extraction timed out".to_string());
            }
        };

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        let msg = stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("yt-dlp failed to extract media info")
            .trim()
            .trim_start_matches("ERROR:")
            .trim();
        let mut clean = redact_err_for_ctx(msg, ctx);
        if let Some(ref relay) = _relay_guard {
            clean = aether_core::security::redact_proxy_secrets(
                &clean,
                std::slice::from_ref(&relay.auth_password),
            );
        }
        return Err(clean);
    }

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    serde_json::from_str::<Value>(stdout.trim())
        .map_err(|e| format!("Invalid yt-dlp JSON output: {e}"))
}

/// Analyze a media URL or playlist using `yt-dlp` (max 3 concurrent runs, cookie-less retry fallback).
pub async fn analyze_with_ytdlp(url: &str, ctx: &ResolverContext) -> Vec<GrabbedItem> {
    static YT_ID_RE: OnceLock<Regex> = OnceLock::new();
    if let Err(ResolverError::ProxyRequired(msg)) =
        crate::resolve_validated_proxy(url, ctx.proxy_url.as_deref())
    {
        let mut err = policy_error_item(url, &msg);
        err.engine = "ytdlp".into();
        return vec![err];
    }
    if ctx.check_proxy_required(url) {
        let mut err = policy_error_item(url, crate::ALWAYS_PROXY_BLOCK_MSG);
        err.engine = "ytdlp".into();
        return vec![err];
    }
    let Some(ytdlp_bin) = find_binary("yt-dlp") else {
        if is_media_host(url) {
            let host = safe_url_hostname(url, "Media");
            let mut err = make_error_item(
                url,
                &host,
                "yt-dlp is not installed — install yt-dlp to download streaming media.",
                Some(false),
            );
            err.engine = "ytdlp".into();
            err.category = "video".into();
            return vec![err];
        }
        return Vec::new();
    };

    let has_cookies = {
        let cb = ctx.settings.cookies_browser.trim().to_ascii_lowercase();
        (cb == "file" && !ctx.settings.cookies_file.trim().is_empty())
            || resolve_ytdlp_browser_arg(&cb).is_some()
    };

    let mut result = run_ytdlp_json(&ytdlp_bin, url, ctx, has_cookies).await;
    if let Err(ref err_msg) = result {
        let low = err_msg.to_ascii_lowercase();
        if low.contains("always-proxy") || low.contains("invalid proxy url") {
            let mut err = policy_error_item(url, err_msg);
            err.engine = "ytdlp".into();
            return vec![err];
        }
        if has_cookies
            && !low.contains("unsupported url")
            && let Ok(val) = run_ytdlp_json(&ytdlp_bin, url, ctx, false).await
        {
            result = Ok(val);
        }
    }

    let info = match result {
        Ok(v) => v,
        Err(err_msg) => {
            if is_media_host(url) {
                let host = safe_url_hostname(url, "Media")
                    .trim_start_matches("www.")
                    .to_string();
                let low = err_msg.to_ascii_lowercase();
                let can_verify = [
                    "sign in",
                    "bot",
                    "cookies",
                    "login",
                    "log in",
                    "age",
                    "403",
                    "429",
                    "cloudflare",
                    "captcha",
                    "challenge",
                    "private",
                    "members-only",
                    "confirm you're not a bot",
                ]
                .iter()
                .any(|kw| low.contains(kw));
                let mut err = make_error_item(url, &host, &err_msg, Some(can_verify));
                err.engine = "ytdlp".into();
                err.category = "video".into();
                return vec![err];
            }
            return Vec::new();
        }
    };

    let default_quality = if ctx.settings.default_quality.is_empty() {
        "best"
    } else {
        ctx.settings.default_quality.as_str()
    };

    // Playlist entries
    if let Some(entries) = info.get("entries").and_then(Value::as_array) {
        let pkg_name = sanitize_filename(
            info.get("title")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Media Playlist"),
        );
        let yt_re = YT_ID_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{11}$").unwrap());
        let mut items = Vec::new();
        let mut blocked_any = false;

        for entry in entries.iter().take(150) {
            if entry.is_null() {
                continue;
            }
            let mut entry_url = entry
                .get("webpage_url")
                .or_else(|| entry.get("url"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if entry_url.is_empty() {
                continue;
            }
            let entry_is_http = Url::parse(&entry_url)
                .map(|u| matches!(u.scheme(), "http" | "https"))
                .unwrap_or(false);
            if !entry_is_http {
                let ie_low = entry
                    .get("ie_key")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if ie_low.contains("youtube") && yt_re.is_match(&entry_url) {
                    entry_url = format!("https://www.youtube.com/watch?v={entry_url}");
                } else {
                    continue;
                }
            }
            let raw_stream = entry
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let raw_manifest = entry
                .get("manifest_url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let entry_has_http_internal = |candidate: &str| -> bool {
                !candidate.is_empty()
                    && Url::parse(candidate)
                        .map(|u| matches!(u.scheme(), "http" | "https"))
                        .unwrap_or(false)
                    && is_remote_to_internal(url, candidate)
            };
            let entry_formats_internal = ["formats", "requested_formats"].iter().any(|arr_key| {
                entry
                    .get(*arr_key)
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter().any(|fmt| {
                            ["url", "manifest_url"].iter().any(|u_key| {
                                fmt.get(*u_key)
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .is_some_and(entry_has_http_internal)
                            })
                        })
                    })
            });
            if is_remote_to_internal(url, &entry_url)
                || entry_has_http_internal(raw_stream)
                || entry_has_http_internal(raw_manifest)
                || entry_formats_internal
            {
                blocked_any = true;
                continue;
            }

            let title = sanitize_filename(
                entry
                    .get("title")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("media"),
            );
            let ext = match default_quality {
                "audio_mp3" => "mp3",
                "audio_flac" => "flac",
                _ => entry
                    .get("ext")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("mp4"),
            };
            let fname = if title.to_ascii_lowercase().ends_with(&format!(".{ext}")) {
                title
            } else {
                format!("{title}.{ext}")
            };

            let mut item = GrabbedItem::ready(entry_url.clone(), fname);
            item.resolved_url = entry_url;
            item.package_name = pkg_name.clone();
            item.size_bytes = entry
                .get("filesize")
                .or_else(|| entry.get("filesize_approx"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            item.engine = "ytdlp".into();
            item.category = if default_quality.starts_with("audio_") {
                "audio".into()
            } else {
                "video".into()
            };
            item.thumbnail = pick_thumbnail(entry);
            item.duration = entry.get("duration").map(json_duration_secs).unwrap_or(0);
            item.uploader = entry
                .get("uploader")
                .or_else(|| entry.get("channel"))
                .or_else(|| info.get("uploader"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            item.formats = DEFAULT_MEDIA_FORMATS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            item.selected_format = default_quality.to_string();
            item.is_live = entry
                .get("is_live")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            item.was_live = entry
                .get("was_live")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            apply_media_info(&mut item, entry, default_quality);
            items.push(item);
        }

        if items.is_empty() && blocked_any {
            return vec![policy_error_item(
                url,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
            )];
        }
        return items;
    }

    // Single media item
    let raw_webpage = info
        .get("webpage_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(url);
    let raw_stream = info.get("url").and_then(Value::as_str).unwrap_or("").trim();
    let raw_manifest = info
        .get("manifest_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let has_http_internal = |candidate: &str| -> bool {
        !candidate.is_empty()
            && Url::parse(candidate)
                .map(|u| matches!(u.scheme(), "http" | "https"))
                .unwrap_or(false)
            && is_remote_to_internal(url, candidate)
    };
    let formats_have_internal = ["formats", "requested_formats"].iter().any(|arr_key| {
        info.get(*arr_key)
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|fmt| {
                    ["url", "manifest_url"].iter().any(|u_key| {
                        fmt.get(*u_key)
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .is_some_and(has_http_internal)
                    })
                })
            })
    });
    if is_remote_to_internal(url, raw_webpage)
        || has_http_internal(raw_stream)
        || has_http_internal(raw_manifest)
        || formats_have_internal
    {
        return vec![policy_error_item(
            url,
            "Blocked: the remote link redirects to a local (loopback) or internal network address.",
        )];
    }

    let resolved_media_url = if is_http_url(raw_webpage) {
        raw_webpage.to_string()
    } else {
        url.to_string()
    };
    let is_live = info
        .get("is_live")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let was_live = info
        .get("was_live")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let title = sanitize_filename(
        info.get("title")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("media"),
    );
    let ext = match default_quality {
        "audio_mp3" => "mp3",
        "audio_flac" => "flac",
        _ if is_live => "ts",
        _ => info
            .get("ext")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("mp4"),
    };
    let fname = if title.to_ascii_lowercase().ends_with(&format!(".{ext}")) {
        title
    } else {
        format!("{title}.{ext}")
    };
    let uploader = info
        .get("uploader")
        .or_else(|| info.get("channel"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| safe_url_hostname(url, "Media Downloads"));

    let mut single = GrabbedItem::ready(url.to_string(), fname);
    single.resolved_url = resolved_media_url;
    single.package_name = if uploader.is_empty() {
        "Media Downloads".into()
    } else {
        uploader.clone()
    };
    single.size_bytes = if is_live {
        0
    } else {
        info.get("filesize")
            .or_else(|| info.get("filesize_approx"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    single.engine = "ytdlp".into();
    single.category = if default_quality.starts_with("audio_")
        || info.get("vcodec").and_then(Value::as_str) == Some("none")
    {
        "audio".into()
    } else {
        "video".into()
    };
    single.thumbnail = pick_thumbnail(&info);
    single.duration = info.get("duration").map(json_duration_secs).unwrap_or(0);
    single.uploader = uploader;
    single.formats = DEFAULT_MEDIA_FORMATS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    single.selected_format = default_quality.to_string();
    single.is_live = is_live;
    single.was_live = was_live;
    apply_media_info(&mut single, &info, default_quality);
    vec![single]
}

// ── Deep HTML Scraper ──────────────────────────────────────────────────────────────────────

fn is_scrapable_link(page_url: &str, link: &str) -> bool {
    Url::parse(link)
        .map(|u| matches!(u.scheme(), "http" | "https") && !is_remote_to_internal(page_url, link))
        .unwrap_or(false)
}

fn parse_scraped_html(
    html_text: &str,
    page_url: &str,
    base_url: &str,
) -> (String, Vec<String>, Vec<String>) {
    static META_URL_RE: OnceLock<Regex> = OnceLock::new();
    let doc = Html::parse_document(html_text);
    let safe_host = safe_url_hostname(page_url, "Web Page");
    let page_title = Selector::parse("title")
        .ok()
        .and_then(|s| doc.select(&s).next())
        .map(|el| {
            let t: String = el.text().collect();
            let clean = sanitize_filename(t.trim());
            clean.chars().take(64).collect::<String>()
        })
        .filter(|s| !s.is_empty() && s != "download")
        .unwrap_or(safe_host);

    const NAV_WORDS: &[&str] = &[
        "login", "signin", "signup", "register", "pricing", "premium", "terms", "privacy", "about",
        "contact", "faq", "help", "dmca", "support", "blog", "api",
    ];

    let mut found_urls = Vec::new();
    let mut found_magnets = Vec::new();
    let mut seen = HashSet::new();

    for (tag, attr) in [
        ("a", "href"),
        ("a", "data-download-url"),
        ("button", "data-download-url"),
        ("video", "src"),
        ("audio", "src"),
        ("source", "src"),
    ] {
        let Ok(sel) = Selector::parse(tag) else {
            continue;
        };
        for el in doc.select(&sel) {
            let Some(raw_ref) = el.value().attr(attr).map(str::trim) else {
                continue;
            };
            if raw_ref.is_empty() {
                continue;
            }
            let low_ref = raw_ref.to_ascii_lowercase();
            if low_ref.starts_with('#')
                || low_ref.starts_with("javascript:")
                || low_ref.starts_with("mailto:")
                || low_ref.starts_with("data:")
            {
                continue;
            }
            if low_ref.starts_with("magnet:?") {
                if seen.insert(raw_ref.to_string()) {
                    found_magnets.push(raw_ref.to_string());
                }
                continue;
            }
            let Some(joined) = resolve_relative_url(base_url, raw_ref) else {
                continue;
            };
            let abs_url = normalize_share_url(&joined);
            if seen.contains(&abs_url) || !is_scrapable_link(page_url, &abs_url) {
                continue;
            }

            let has_dl_attr = tag == "a" && el.value().attr("download").is_some();
            let path_decoded = Url::parse(&abs_url)
                .ok()
                .map(|u| {
                    percent_decode_str(u.path())
                        .decode_utf8_lossy()
                        .to_ascii_lowercase()
                })
                .unwrap_or_default();
            if DEEP_SCAN_SKIP_EXTS
                .iter()
                .any(|e| path_decoded.ends_with(e))
                && !(has_dl_attr || attr == "data-download-url")
            {
                continue;
            }

            let mut is_deep_fh = false;
            if is_file_host(&abs_url)
                && let Ok(p_abs) = Url::parse(&abs_url)
            {
                let h_abs = p_abs
                    .host_str()
                    .map(normalize_host_dots)
                    .unwrap_or_default();
                let path_abs = p_abs.path().trim();
                let path_low = path_abs.to_ascii_lowercase();
                let segs: Vec<&str> = path_abs.split('/').filter(|s| !s.is_empty()).collect();
                let frag = p_abs.fragment().unwrap_or("");
                if host_matches_domain(&h_abs, "mega.nz")
                    || host_matches_domain(&h_abs, "mega.co.nz")
                {
                    is_deep_fh = (path_low.contains("/file/") || frag.starts_with('!'))
                        && !path_low.contains("/folder/")
                        && !frag.is_empty();
                } else if matches!(
                    h_abs.as_str(),
                    "github.com" | "www.github.com" | "codeberg.org"
                ) || host_matches_domain(&h_abs, "gitlab.com")
                {
                    is_deep_fh = [
                        "/releases/download/",
                        "/archive/",
                        "/raw/",
                        "/-/raw/",
                        "/blob/",
                        "/-/blob/",
                        "/src/branch/",
                    ]
                    .iter()
                    .any(|tok| path_low.contains(tok));
                } else if ((path_low.starts_with("/api/file/")
                    || path_low.starts_with("/api/download/"))
                    && !path_low.ends_with("/info")
                    && !path_low.ends_with("/thumbnail")
                    && !path_low.ends_with("/preview"))
                    || (host_matches_domain(&h_abs, "1fichier.com") && p_abs.query().is_some())
                {
                    is_deep_fh = true;
                } else if let Some(&first_seg) = segs.first()
                    && !NAV_WORDS.contains(&first_seg.to_ascii_lowercase().as_str())
                    && !["/folder/", "/folders/", "/album/", "/a/"]
                        .iter()
                        .any(|tok| path_low.contains(tok))
                {
                    is_deep_fh = true;
                }
            }

            if is_direct_extension(&abs_url)
                || has_dl_attr
                || attr == "data-download-url"
                || is_deep_fh
            {
                seen.insert(abs_url.clone());
                found_urls.push(abs_url);
            }
        }
    }

    // Check <meta http-equiv="refresh" content="0;url=...">
    if let Ok(meta_sel) = Selector::parse("meta[http-equiv]") {
        let meta_re =
            META_URL_RE.get_or_init(|| Regex::new(r#"(?i)url\s*=\s*['"]?([^'";\s]+)"#).unwrap());
        for meta in doc.select(&meta_sel) {
            if meta
                .value()
                .attr("http-equiv")
                .is_some_and(|v| v.eq_ignore_ascii_case("refresh"))
                && let Some(content) = meta.value().attr("content")
                && let Some(caps) = meta_re.captures(content)
            {
                let raw_u = html_unescape(&caps[1]);
                if let Some(joined) = resolve_relative_url(base_url, &raw_u) {
                    let abs_u = normalize_share_url(&joined);
                    if !seen.contains(&abs_u)
                        && is_direct_extension(&abs_u)
                        && is_scrapable_link(page_url, &abs_u)
                    {
                        seen.insert(abs_u.clone());
                        found_urls.push(abs_u);
                    }
                }
            }
        }
    }

    (page_title, found_magnets, found_urls)
}

/// Deep-scan a generic HTML page (4 MiB cap, CAPTCHA rejection) for up to 15 magnets & 100 links
/// sorted by host speed tier.
pub async fn scrape_download_links(url: &str, ctx: &ResolverContext) -> Vec<GrabbedItem> {
    let client = match build_resolver_client(url, ctx, 12) {
        Ok(c) => c,
        Err(ResolverError::ProxyRequired(msg)) => return vec![policy_error_item(url, &msg)],
        Err(_) => return Vec::new(),
    };
    let jar = build_initial_jar(ctx, url);
    let mut hdrs = HashMap::new();
    hdrs.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
    let rf = origin_referer(url);
    if !rf.is_empty() {
        hdrs.insert("Referer".into(), rf);
    }

    let hop_guard = make_proxy_hop_guard(ctx, url);
    let rr = match send_with_redirects_guarded(
        &client,
        Method::GET,
        url,
        &hdrs,
        false,
        ctx.proxy_url.as_deref(),
        Some(jar),
        hop_guard.as_deref(),
    )
    .await
    .map_err(map_net_err)
    {
        Ok(r) => r,
        Err(ResolverError::ProxyRequired(msg)) => return vec![policy_error_item(url, &msg)],
        Err(_) => return Vec::new(),
    };
    if let Err(ResolverError::ProxyRequired(msg)) = check_proxy_hop(ctx, url, &rr.final_url) {
        return vec![policy_error_item(url, &msg)];
    }
    let status = rr.response.status().as_u16();
    if status >= 400 || is_remote_to_internal(url, &rr.final_url) {
        return Vec::new();
    }
    let ctype = rr
        .response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !ctype.contains("html") {
        return Vec::new();
    }
    let Ok(html_text) = try_read_bounded_text(rr.response, MAX_RESOLVER_HTML_BYTES).await else {
        return Vec::new();
    };
    if detect_captcha_or_challenge(&html_text, status).is_some() {
        return Vec::new();
    }

    let base_url = rr.final_url;
    let (page_title, found_magnets, found_urls) = parse_scraped_html(&html_text, url, &base_url);

    let mut items = Vec::new();
    for mag in found_magnets.into_iter().take(15) {
        for mut mt in analyze_torrent_source(&mag, None, ctx).await {
            mt.package_name = page_title.clone();
            items.push(mt);
        }
    }

    for link in found_urls.into_iter().take(100) {
        let h_link = Url::parse(&link)
            .ok()
            .and_then(|u| u.host_str().map(normalize_host_dots))
            .unwrap_or_default();
        let is_mega =
            host_matches_domain(&h_link, "mega.nz") || host_matches_domain(&h_link, "mega.co.nz");
        let mut fname = filename_from_url(&link, "");
        if is_mega
            && (matches!(fname.as_str(), "" | "file" | "download")
                || fname.eq_ignore_ascii_case(&h_link))
        {
            fname = "MEGA File".into();
        } else if fname.eq_ignore_ascii_case(&h_link) && is_file_host(&link) {
            let hk = host_key_from_url(&link);
            let stem = if !hk.is_empty() {
                hk
            } else {
                h_link.split('.').next().unwrap_or("host").to_string()
            };
            fname = format!("{stem}_download");
        }
        let eng = if is_mega { "mega" } else { "http" };
        let (_, tier) = classify_host_speed(&link, false, eng);
        let mut item = GrabbedItem::ready(link.clone(), fname);
        item.resolved_url = if is_mega { String::new() } else { link.clone() };
        item.package_name = page_title.clone();
        item.engine = eng.into();
        item.formats = vec!["best".into()];
        item.selected_format = "best".into();
        if !is_mega {
            let ref_val = if aether_net::client::same_normalized_origin(&base_url, &link) {
                base_url.clone()
            } else {
                aether_net::client::origin_referer(&base_url)
            };
            if !ref_val.is_empty() {
                item.extra_headers.insert("Referer".into(), ref_val);
                crate::strip_https_referer_on_http_target(&mut item.extra_headers, &link);
            }
        }
        item.host_key = host_key_from_url(&link);
        item.speed_tier = tier.into();
        items.push(item);
    }

    items.sort_by_key(|it| classify_host_speed(&it.url, false, &it.engine).0);
    items
}

// ── Data URI & FTP Helpers ─────────────────────────────────────────────────────────────────

fn analyze_data_uri(url: &str) -> Vec<GrabbedItem> {
    let rest = url
        .strip_prefix("data:")
        .or_else(|| {
            if url
                .as_bytes()
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"data:"))
            {
                Some(&url[5..])
            } else {
                None
            }
        })
        .unwrap_or("");
    let (header, payload) = rest.split_once(',').unwrap_or((rest, ""));
    let mime = header
        .split(';')
        .next()
        .filter(|p| p.contains('/'))
        .map(|p| p.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "application/octet-stream".into());
    let is_b64 = header.to_ascii_lowercase().contains(";base64");
    let size = if is_b64 {
        let cleaned: String = percent_decode_str(payload)
            .decode_utf8_lossy()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        B64_STD
            .decode(cleaned.as_bytes())
            .or_else(|_| B64_URL.decode(cleaned.as_bytes()))
            .map(|b| b.len() as u64)
            .unwrap_or(0)
    } else {
        percent_decode_str(payload).collect::<Vec<u8>>().len() as u64
    };
    let ext = match mime.as_str() {
        "image/png" => ".png",
        "image/jpeg" => ".jpg",
        "image/webp" => ".webp",
        "image/gif" => ".gif",
        "application/pdf" => ".pdf",
        "application/json" => ".json",
        "text/plain" => ".txt",
        "text/html" => ".html",
        "application/zip" => ".zip",
        _ => ".bin",
    };
    let fname = format!("embedded_data{ext}");
    let mut item = GrabbedItem::ready(url.to_string(), fname.clone());
    item.resolved_url = url.to_string();
    item.package_name = "Embedded Data".into();
    item.size_bytes = size;
    item.engine = "data".into();
    item.category = infer_category(&fname, &mime);
    item.formats = vec!["best".into()];
    item.selected_format = "best".into();
    item.supports_range = false;
    vec![item]
}

async fn analyze_ftp(url: &str) -> Vec<GrabbedItem> {
    let host = safe_url_hostname(url, "ftp");
    match probe_ftp(url).await {
        Ok(res) => {
            let mut item = GrabbedItem::ready(url.to_string(), res.filename.clone());
            item.resolved_url = url.to_string();
            item.package_name = host;
            item.size_bytes = res.size_bytes;
            item.engine = "ftp".into();
            item.category = infer_category(&res.filename, "");
            item.formats = vec!["best".into()];
            item.selected_format = "best".into();
            item.supports_range = res.supports_range;
            vec![item]
        }
        Err(_) => {
            let fname = filename_from_url(url, "");
            let mut item = GrabbedItem::ready(url.to_string(), fname.clone());
            item.resolved_url = url.to_string();
            item.package_name = host;
            item.size_bytes = 0;
            item.engine = "ftp".into();
            item.category = infer_category(&fname, "");
            item.formats = vec!["best".into()];
            item.selected_format = "best".into();
            item.supports_range = true;
            vec![item]
        }
    }
}

fn safe_url_hostname(raw_url: &str, default: &str) -> String {
    Url::parse(raw_url)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.trim_matches(|c| c == '[' || c == ']').to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn policy_error_item(url: &str, message: &str) -> GrabbedItem {
    let host = safe_url_hostname(url, "Blocked Link");
    make_error_item(url, &host, message, Some(false))
}

fn resolve_local_torrent_candidate(raw: &str) -> Option<std::path::PathBuf> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let low = s.to_ascii_lowercase();
    if [
        "http://", "https://", "hxxp://", "hxxps://", "ftp://", "ftps://", "magnet:", "data:",
    ]
    .iter()
    .any(|p| low.starts_with(p))
    {
        return None;
    }
    if s.contains("://") && !low.starts_with("file://") {
        return None;
    }
    let cand = resolve_local_torrent_path(s);
    if cand
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("torrent"))
        && cand.is_file()
    {
        Some(cand)
    } else {
        None
    }
}

// ── Full 16-Step `analyze_url` Pipeline ────────────────────────────────────────────────────

/// Analyze any URL or local `.torrent` path through the full 16-step AetherDL LinkGrabber pipeline.
pub async fn analyze_url(url: &str, ctx: &ResolverContext) -> Vec<GrabbedItem> {
    let mut results = analyze_url_impl(url, ctx).await;
    for it in &mut results {
        if it.speed_tier.is_empty() {
            let is_deb = it.status != "error" && it.package_name.starts_with("Debrid (");
            it.speed_tier = classify_host_speed(&it.url, is_deb, &it.engine).1.into();
        }
    }
    results
}

fn clear_cookies_if_cross_site(raw_origin: &str, next_url: &str, ctx: &mut ResolverContext) {
    if ctx.cookie_header.is_some() && !same_site_for_cookies(raw_origin, next_url) {
        ctx.cookie_header = None;
    }
}

async fn analyze_url_impl(raw_url: &str, ctx: &ResolverContext) -> Vec<GrabbedItem> {
    let raw_origin = raw_url.trim();
    let mut url = raw_origin.to_string();
    let mut eff_ctx = ctx.clone();
    let has_debrid = eff_ctx.has_debrid();
    let debrid_allowed = has_debrid && !eff_ctx.debrid_blocked_by_proxy_policy();
    let deb_proxy = eff_ctx.debrid_proxy().map(str::to_string);

    // Step 1: Offline static redirect unwrapping (with SSRF & Always-Proxy fail-closed guard)
    let low_init = url.to_ascii_lowercase();
    if low_init.starts_with("http://") || low_init.starts_with("https://") {
        let static_unwrapped = match unwrap_static_redirects_checked(&url) {
            Ok(u) => u,
            Err(ResolverError::BlockedInternal(_)) => {
                return vec![policy_error_item(
                    &url,
                    "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                )];
            }
            Err(_) => url.clone(),
        };
        if static_unwrapped != url {
            if is_remote_to_internal(&url, &static_unwrapped) {
                return vec![policy_error_item(
                    &url,
                    "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                )];
            }
            if !eff_ctx.debrid_only && eff_ctx.check_proxy_required(&static_unwrapped) {
                return vec![policy_error_item(
                    &url,
                    "Always-Proxy mode blocked this link: it redirects to a host that must be proxied, but no proxy route is active for the original link.",
                )];
            }
            clear_cookies_if_cross_site(raw_origin, &static_unwrapped, &mut eff_ctx);
            url = static_unwrapped;
        }
    }

    // Step 2: Fail-closed `debrid_only` path under Always-Proxy when no proxy is available
    if eff_ctx.debrid_only {
        if has_debrid && eff_ctx.debrid_blocked_by_proxy_policy() {
            return vec![policy_error_item(&url, crate::ALWAYS_PROXY_BLOCK_MSG)];
        }
        if debrid_allowed
            && (is_debrid_only_host(&url)
                || is_file_host(&url)
                || is_debrid_supported_host_with_local_address(
                    &url,
                    &eff_ctx.settings.debrid_provider,
                    &eff_ctx.settings.debrid_api_key,
                    deb_proxy.as_deref(),
                    eff_ctx.local_address.as_deref(),
                )
                .await
                    == Some(true))
            && let Some(deb_item) = unrestrict_link_with_local_address(
                &eff_ctx.settings.debrid_provider,
                &eff_ctx.settings.debrid_api_key,
                &url,
                deb_proxy.as_deref(),
                eff_ctx.local_address.as_deref(),
            )
            .await
            && deb_item.status == "ready"
        {
            return vec![deb_item];
        }
        return Vec::new();
    }

    let low = url.to_ascii_lowercase();

    // Step 3: Embedded `data:` URI
    if low.starts_with("data:") {
        return analyze_data_uri(&url);
    }

    // Step 4: `magnet:` URI
    if low.starts_with("magnet:") {
        return analyze_torrent_source(&url, None, &eff_ctx).await;
    }

    // Step 5: Local `.torrent` file / `file://` URI (32 MiB cap)
    if let Some(local_tor) = resolve_local_torrent_candidate(&url) {
        return match read_bounded_torrent_bytes(&local_tor) {
            Ok(raw) => analyze_torrent_source(&url, Some(&raw), &eff_ctx).await,
            Err(e) => {
                let mut err = make_error_item(&url, "BitTorrent", &e.to_string(), Some(false));
                err.engine = "torrent".into();
                vec![err]
            }
        };
    }

    // Step 6: `ftp://` / `ftps://` (respecting Always-Proxy direct-FTP block)
    if low.starts_with("ftp://") || low.starts_with("ftps://") {
        if !eff_ctx.allow_direct_ftp
            || eff_ctx.check_proxy_required(&url)
            || eff_ctx
                .proxy_required_check
                .as_ref()
                .is_some_and(|cb| cb(&url))
            || (eff_ctx
                .settings
                .proxy_mode
                .trim()
                .eq_ignore_ascii_case("always_proxy")
                && !is_loopback_url(&url))
        {
            let mut err = make_error_item(
                &url,
                "FTP",
                "Always-Proxy mode blocks direct FTP/FTPS connections to prevent real-IP leaks. Switch Proxy Mode to Auto-Rotate or Off, or exclude this host in Proxy Hosts Filter.",
                Some(false),
            );
            err.engine = "ftp".into();
            return vec![err];
        }
        return analyze_ftp(&url).await;
    }

    // Step 7: Direct MEGA links (with Debrid fallback on bandwidth quota)
    if let Ok(p_orig) = Url::parse(&url) {
        let host_orig = p_orig
            .host_str()
            .map(normalize_host_dots)
            .unwrap_or_default();
        if host_matches_domain(&host_orig, "mega.nz")
            || host_matches_domain(&host_orig, "mega.co.nz")
        {
            if eff_ctx.check_proxy_required(&url)
                || eff_ctx.check_proxy_required(aether_net::mega::MEGA_API_URL)
            {
                let mut err = policy_error_item(&url, crate::ALWAYS_PROXY_BLOCK_MSG);
                err.engine = "mega".into();
                err.host_key = "mega".into();
                return vec![err];
            }
            let route = match eff_ctx.checked_route_spec() {
                Ok(r) => r,
                Err(ResolverError::ProxyRequired(msg)) => {
                    let mut err = policy_error_item(&url, &msg);
                    err.engine = "mega".into();
                    err.host_key = "mega".into();
                    return vec![err];
                }
                Err(e) => {
                    let mut err = make_error_item(
                        &url,
                        "MEGA",
                        &redact_err_for_ctx(&e.to_string(), &eff_ctx),
                        Some(false),
                    );
                    err.engine = "mega".into();
                    err.host_key = "mega".into();
                    return vec![err];
                }
            };
            match resolve_mega_url(&url, &route, None).await {
                Ok(mega_items) => {
                    let all_quota_err = debrid_allowed
                        && !mega_items.is_empty()
                        && mega_items.iter().all(|it| it.status == "error")
                        && mega_items.iter().any(|it| {
                            let l = it.error.to_ascii_lowercase();
                            l.contains("quota") || l.contains("bandwidth")
                        });
                    if all_quota_err
                        && let Some(deb) = unrestrict_link_with_local_address(
                            &eff_ctx.settings.debrid_provider,
                            &eff_ctx.settings.debrid_api_key,
                            &url,
                            deb_proxy.as_deref(),
                            eff_ctx.local_address.as_deref(),
                        )
                        .await
                        && deb.status == "ready"
                    {
                        return vec![deb];
                    }
                    return mega_items;
                }
                Err(NetError::MegaQuotaExceeded { wait_seconds, .. }) => {
                    if debrid_allowed
                        && let Some(deb) = unrestrict_link_with_local_address(
                            &eff_ctx.settings.debrid_provider,
                            &eff_ctx.settings.debrid_api_key,
                            &url,
                            deb_proxy.as_deref(),
                            eff_ctx.local_address.as_deref(),
                        )
                        .await
                        && deb.status == "ready"
                    {
                        return vec![deb];
                    }
                    let mins = ((wait_seconds / 60.0).ceil() as u64).max(1);
                    let mut err = make_error_item(
                        &url,
                        "MEGA",
                        &format!("MEGA bandwidth quota exceeded (wait ~{mins} min)."),
                        Some(false),
                    );
                    err.engine = "mega".into();
                    err.host_key = "mega".into();
                    return vec![err];
                }
                Err(NetError::ProxyRequired(msg)) => {
                    let mut err = policy_error_item(&url, &msg);
                    err.engine = "mega".into();
                    err.host_key = "mega".into();
                    return vec![err];
                }
                Err(e) => {
                    let mut err = make_error_item(
                        &url,
                        "MEGA",
                        &redact_err_for_ctx(&e.to_string(), &eff_ctx),
                        Some(false),
                    );
                    err.engine = "mega".into();
                    err.host_key = "mega".into();
                    return vec![err];
                }
            }
        }
    }

    // Step 8: Fast-path known video/audio media platforms (skipping outbound redirectors)
    if is_media_host(&url) && !is_file_host(&url) && !should_check_query_redirect(&url) {
        return analyze_with_ytdlp(&url, &eff_ctx).await;
    }

    // Step 9: Dynamic shortener / redirect chain unwrapping (SSRF + Always-Proxy fail-closed)
    let pre_unwrap_url = url.clone();
    let (unwrapped_url, is_ad_gate) = match unwrap_redirect_chain(&url, &eff_ctx).await {
        Ok(v) => v,
        Err(ResolverError::BlockedInternal(_)) => {
            return vec![policy_error_item(
                &pre_unwrap_url,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
            )];
        }
        Err(ResolverError::ProxyRequired(msg)) => {
            return vec![policy_error_item(&pre_unwrap_url, &msg)];
        }
        Err(_) => (url.clone(), is_ad_shortener_host(&url)),
    };
    if is_remote_to_internal(&pre_unwrap_url, &unwrapped_url) {
        return vec![policy_error_item(
            &pre_unwrap_url,
            "Blocked: the remote link redirects to a local (loopback) or internal network address.",
        )];
    }
    if unwrapped_url != pre_unwrap_url && eff_ctx.check_proxy_required(&unwrapped_url) {
        return vec![policy_error_item(
            &pre_unwrap_url,
            "Always-Proxy mode blocked this link: it redirects to a host that must be proxied, but no proxy route is active for the original link.",
        )];
    }
    if is_ad_gate {
        return vec![make_error_item(
            &unwrapped_url,
            "Link Redirector",
            "Interactive ad-redirect link — click 'Verify in App' to follow the chain until the final download URL is captured automatically.",
            Some(true),
        )];
    }
    if unwrapped_url != pre_unwrap_url {
        clear_cookies_if_cross_site(raw_origin, &unwrapped_url, &mut eff_ctx);
    }
    url = unwrapped_url;
    let low_unwrapped = url.to_ascii_lowercase();
    if low_unwrapped.starts_with("magnet:") {
        return analyze_torrent_source(&url, None, &eff_ctx).await;
    }
    if low_unwrapped.starts_with("ftp://") || low_unwrapped.starts_with("ftps://") {
        if !eff_ctx.allow_direct_ftp
            || eff_ctx.check_proxy_required(&url)
            || eff_ctx
                .proxy_required_check
                .as_ref()
                .is_some_and(|cb| cb(&url))
            || (eff_ctx
                .settings
                .proxy_mode
                .trim()
                .eq_ignore_ascii_case("always_proxy")
                && !is_loopback_url(&url))
        {
            let mut err = make_error_item(
                &url,
                "FTP",
                "Always-Proxy mode blocks direct FTP/FTPS connections to prevent real-IP leaks.",
                Some(false),
            );
            err.engine = "ftp".into();
            return vec![err];
        }
        return analyze_ftp(&url).await;
    }

    // Step 10: Dedicated file host resolvers (filehosters, cloud shares, code forges, galleries, Debrid)
    match resolve_file_host(&url, &eff_ctx).await {
        Ok(Some(host_items)) if !host_items.is_empty() => return host_items,
        Err(ResolverError::HostCooldownDetected {
            host_key, message, ..
        }) => {
            let mut err = make_error_item(
                &url,
                &safe_url_hostname(
                    &url,
                    if host_key.is_empty() {
                        "File Host"
                    } else {
                        &host_key
                    },
                ),
                &message,
                Some(true),
            );
            err.host_key = if host_key.is_empty() {
                host_key_from_url(&url)
            } else {
                host_key
            };
            return vec![err];
        }
        Err(ResolverError::BlockedInternal(_)) => {
            return vec![policy_error_item(
                &url,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
            )];
        }
        Err(ResolverError::ProxyRequired(msg)) => {
            return vec![policy_error_item(&url, &msg)];
        }
        _ => {}
    }

    // Step 11: Known media platforms post-unwrap
    if is_media_host(&url) {
        return analyze_with_ytdlp(&url, &eff_ctx).await;
    }

    let effective_url = normalize_share_url(&url);
    if effective_url != url {
        if is_remote_to_internal(&url, &effective_url) {
            return vec![policy_error_item(
                &url,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
            )];
        }
        if eff_ctx.check_proxy_required(&effective_url) {
            return vec![policy_error_item(
                &url,
                "Always-Proxy mode blocked this link: it redirects to a host that must be proxied, but no proxy route is active for the original link.",
            )];
        }
        clear_cookies_if_cross_site(raw_origin, &effective_url, &mut eff_ctx);
    }
    let host_pkg = safe_url_hostname(&effective_url, &safe_url_hostname(&url, "Direct Downloads"));
    let path_lower = Url::parse(&effective_url)
        .ok()
        .map(|u| {
            percent_decode_str(u.path())
                .decode_utf8_lossy()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();

    // Step 12: Streaming manifests (.m3u8 / .mpd)
    if path_lower.ends_with(".m3u8") || path_lower.ends_with(".mpd") {
        let media_items = analyze_with_ytdlp(&effective_url, &eff_ctx).await;
        if !media_items.is_empty() {
            return media_items;
        }
    }

    // Step 13: HTTP probe with SSRF & Always-Proxy hop guard
    let mut probe_hdrs = HashMap::new();
    if let Some(ref ck) = eff_ctx.cookie_header
        && !ck.trim().is_empty()
    {
        probe_hdrs.insert("Cookie".into(), ck.clone());
    }
    let probe_res = match build_resolver_client(&effective_url, &eff_ctx, 12) {
        Ok(cli) => {
            let hop_guard = make_proxy_hop_guard(&eff_ctx, &effective_url);
            probe_http_with_client_guarded(
                &cli,
                &effective_url,
                &probe_hdrs,
                eff_ctx.proxy_url.as_deref(),
                true,
                hop_guard.as_deref(),
            )
            .await
            .map_err(map_net_err)
        }
        Err(e) => Err(e),
    };

    let probe = match probe_res {
        Ok(p) => {
            if is_remote_to_internal(&effective_url, &p.final_url) {
                return vec![policy_error_item(
                    &url,
                    "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                )];
            }
            if let Err(ResolverError::ProxyRequired(msg)) =
                check_proxy_hop(&eff_ctx, &effective_url, &p.final_url)
            {
                return vec![policy_error_item(&url, &msg)];
            }
            Some(p)
        }
        Err(ResolverError::BlockedInternal(_)) => {
            return vec![policy_error_item(
                &url,
                "Blocked: the remote link redirects to a local (loopback) or internal network address.",
            )];
        }
        Err(ResolverError::ProxyRequired(msg)) => {
            return vec![policy_error_item(&url, &msg)];
        }
        Err(e) => {
            // Unreachable server: try Debrid if supported, else return clean error
            if debrid_allowed
                && is_debrid_supported_host_with_local_address(
                    &url,
                    &eff_ctx.settings.debrid_provider,
                    &eff_ctx.settings.debrid_api_key,
                    deb_proxy.as_deref(),
                    eff_ctx.local_address.as_deref(),
                )
                .await
                    == Some(true)
                && let Some(deb_item) = unrestrict_link_with_local_address(
                    &eff_ctx.settings.debrid_provider,
                    &eff_ctx.settings.debrid_api_key,
                    &url,
                    deb_proxy.as_deref(),
                    eff_ctx.local_address.as_deref(),
                )
                .await
                && deb_item.status == "ready"
            {
                return vec![deb_item];
            }
            let clean_err: String = redact_err_for_ctx(&e.to_string(), &eff_ctx)
                .chars()
                .take(180)
                .collect();
            return vec![make_error_item(
                &url,
                &host_pkg,
                &format!(
                    "Could not connect to server ({clean_err}). Check your connection or try 'Verify in App'."
                ),
                Some(true),
            )];
        }
    };

    // Step 14: Direct binary file (including bounded 32 MiB HTTP `.torrent` inspection)
    if let Some(ref p) = probe {
        let is_direct_file = p.is_attachment
            || (!p.content_type.is_empty() && !p.is_html)
            || is_direct_extension(&p.final_url);
        if is_direct_file && !p.is_html && p.status_code < 400 {
            let is_torrent_http = (p.content_type == "application/x-bittorrent"
                || p.filename.to_ascii_lowercase().ends_with(".torrent"))
                && p.content_length <= MAX_MAGNET_TORRENT_BYTES as u64;
            if is_torrent_http {
                match build_resolver_client(&p.final_url, &eff_ctx, 12) {
                    Ok(t_cli) => {
                        // Use ONLY `p.resolved_cookie_header` (already filtered through every redirect hop);
                        // NEVER re-scope origin `ctx.cookie_header` / `probe_hdrs` onto `p.final_url`!
                        let torrent_hdrs = build_torrent_fetch_headers(&p.resolved_cookie_header);
                        let hop_guard = make_proxy_hop_guard(&eff_ctx, &p.final_url);
                        match send_with_redirects_guarded(
                            &t_cli,
                            Method::GET,
                            &p.final_url,
                            &torrent_hdrs,
                            false,
                            eff_ctx.proxy_url.as_deref(),
                            None,
                            hop_guard.as_deref(),
                        )
                        .await
                        .map_err(map_net_err)
                        {
                            Ok(rr) => {
                                if let Err(ResolverError::ProxyRequired(msg)) =
                                    check_proxy_hop(&eff_ctx, &p.final_url, &rr.final_url)
                                {
                                    return vec![policy_error_item(&url, &msg)];
                                }
                                if is_remote_to_internal(&effective_url, &rr.final_url) {
                                    return vec![policy_error_item(
                                        &url,
                                        "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                                    )];
                                }
                                if rr.response.status().as_u16() < 400
                                    && let Ok(t_body) = try_read_bounded_bytes(
                                        rr.response,
                                        MAX_MAGNET_TORRENT_BYTES + 1,
                                    )
                                    .await
                                {
                                    let trimmed_start = t_body
                                        .iter()
                                        .position(|b| !b.is_ascii_whitespace())
                                        .unwrap_or(t_body.len());
                                    if t_body.len() <= MAX_MAGNET_TORRENT_BYTES
                                        && trimmed_start < t_body.len()
                                        && t_body[trimmed_start] == b'd'
                                    {
                                        return analyze_torrent_source(
                                            &p.final_url,
                                            Some(&t_body),
                                            &eff_ctx,
                                        )
                                        .await;
                                    }
                                }
                            }
                            Err(ResolverError::ProxyRequired(msg)) => {
                                return vec![policy_error_item(&url, &msg)];
                            }
                            Err(ResolverError::BlockedInternal(_)) => {
                                return vec![policy_error_item(
                                    &url,
                                    "Blocked: the remote link redirects to a local (loopback) or internal network address.",
                                )];
                            }
                            Err(_) => {}
                        }
                    }
                    Err(ResolverError::ProxyRequired(msg)) => {
                        return vec![policy_error_item(&url, &msg)];
                    }
                    Err(_) => {}
                }
            }

            let mut item = GrabbedItem::ready(url.clone(), p.filename.clone());
            item.resolved_url = p.final_url.clone();
            item.package_name = host_pkg.clone();
            item.size_bytes = p.content_length;
            item.engine = "http".into();
            item.category = infer_category(&p.filename, &p.content_type);
            item.formats = vec!["best".into()];
            item.selected_format = "best".into();
            item.supports_range = p.supports_range;
            apply_probe_headers(&mut item, p, &effective_url);
            item.host_key = host_key_from_url(if p.final_url.is_empty() {
                &url
            } else {
                &p.final_url
            });
            return vec![item];
        }
    }

    // Step 15a: Debrid fast-path for supported non-hardcoded hosters
    let debrid_match = if debrid_allowed {
        is_debrid_supported_host_with_local_address(
            &url,
            &eff_ctx.settings.debrid_provider,
            &eff_ctx.settings.debrid_api_key,
            deb_proxy.as_deref(),
            eff_ctx.local_address.as_deref(),
        )
        .await
    } else {
        Some(false)
    };
    if debrid_allowed
        && debrid_match == Some(true)
        && let Some(deb_item) = unrestrict_link_with_local_address(
            &eff_ctx.settings.debrid_provider,
            &eff_ctx.settings.debrid_api_key,
            &url,
            deb_proxy.as_deref(),
            eff_ctx.local_address.as_deref(),
        )
        .await
        && deb_item.status == "ready"
    {
        return vec![deb_item];
    }

    // Step 15b: Universal `yt-dlp` fallback (skip definite dead codes & binary extensions)
    let probe_code = probe.as_ref().map(|p| p.status_code).unwrap_or(200);
    let is_non_media_binary = NON_MEDIA_BINARY_EXTS
        .iter()
        .any(|ext| path_lower.ends_with(ext));
    if !matches!(probe_code, 404 | 410 | 451 | 500 | 502 | 504) && !is_non_media_binary {
        let media_items = analyze_with_ytdlp(&url, &eff_ctx).await;
        if !media_items.is_empty() {
            return media_items;
        }
    }

    // Step 16: Deep HTML page scraping + final HTTP error / HTML webpage / fallback classification
    if eff_ctx.settings.deep_page_scan && probe.as_ref().is_none_or(|p| p.is_html) {
        let scraped = scrape_download_links(&effective_url, &eff_ctx).await;
        if !scraped.is_empty() {
            return scraped;
        }
    }

    let fallback_name = probe
        .as_ref()
        .map(|p| p.filename.clone())
        .unwrap_or_else(|| filename_from_url(&effective_url, ""));

    if let Some(ref p) = probe {
        if p.status_code >= 400 {
            let can_verify = matches!(p.status_code, 401 | 403 | 429 | 503);
            if can_verify
                && debrid_allowed
                && debrid_match.is_none()
                && let Some(deb_item) = unrestrict_link_with_local_address(
                    &eff_ctx.settings.debrid_provider,
                    &eff_ctx.settings.debrid_api_key,
                    &url,
                    deb_proxy.as_deref(),
                    eff_ctx.local_address.as_deref(),
                )
                .await
                && deb_item.status == "ready"
            {
                return vec![deb_item];
            }
            let msg = if can_verify {
                format!(
                    "Server returned HTTP {} — click 'Verify in App' to authenticate or complete verification.",
                    p.status_code
                )
            } else {
                format!("Server returned HTTP {} (file unavailable).", p.status_code)
            };
            let mut err = make_error_item(&url, &host_pkg, &msg, Some(can_verify));
            err.resolved_url = p.final_url.clone();
            err.filename = fallback_name;
            return vec![err];
        }

        if p.is_html {
            if debrid_allowed
                && debrid_match.is_none()
                && let Some(deb_item) = unrestrict_link_with_local_address(
                    &eff_ctx.settings.debrid_provider,
                    &eff_ctx.settings.debrid_api_key,
                    &url,
                    deb_proxy.as_deref(),
                    eff_ctx.local_address.as_deref(),
                )
                .await
                && deb_item.status == "ready"
            {
                return vec![deb_item];
            }
            if !path_lower.ends_with(".html")
                && !path_lower.ends_with(".htm")
                && !path_lower.ends_with(".xhtml")
            {
                let mut err = make_error_item(
                    &url,
                    &host_pkg,
                    "Page is an HTML webpage with no direct download link detected — click 'Verify in App' to trigger and capture the download.",
                    Some(true),
                );
                err.resolved_url = p.final_url.clone();
                err.filename = fallback_name;
                return vec![err];
            }
        }
    }

    let mut item = GrabbedItem::ready(url.clone(), fallback_name.clone());
    item.resolved_url = probe
        .as_ref()
        .map(|p| p.final_url.clone())
        .unwrap_or_else(|| effective_url.clone());
    item.package_name = host_pkg;
    item.size_bytes = probe.as_ref().map(|p| p.content_length).unwrap_or(0);
    item.engine = "http".into();
    item.category = infer_category(
        &fallback_name,
        probe
            .as_ref()
            .map(|p| p.content_type.as_str())
            .unwrap_or(""),
    );
    item.formats = vec!["best".into()];
    item.selected_format = "best".into();
    item.supports_range = probe.as_ref().map(|p| p.supports_range).unwrap_or(false);
    if let Some(ref p) = probe {
        apply_probe_headers(&mut item, p, &effective_url);
    }
    vec![item]
}

fn apply_probe_headers(
    item: &mut GrabbedItem,
    probe: &aether_net::client::ProbeResult,
    origin_url: &str,
) {
    let ck = probe.resolved_cookie_header.trim();
    if !ck.is_empty() {
        item.extra_headers.insert("Cookie".into(), ck.to_string());
    }
    let target_url = if probe.final_url.is_empty() {
        origin_url
    } else {
        probe.final_url.as_str()
    };
    let is_https_downgrade = Url::parse(origin_url)
        .map(|u| u.scheme().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
        && Url::parse(target_url)
            .map(|u| !u.scheme().eq_ignore_ascii_case("https"))
            .unwrap_or(false);
    if !is_https_downgrade && !origin_url.is_empty() {
        let rf = origin_referer(origin_url);
        if !rf.is_empty() {
            item.extra_headers.insert("Referer".into(), rf);
        }
    }
}

fn build_torrent_fetch_headers(resolved_cookie_header: &str) -> HashMap<String, String> {
    let mut hdrs = HashMap::new();
    let ck = resolved_cookie_header.trim();
    if !ck.is_empty() {
        hdrs.insert("Cookie".into(), ck.to_string());
    }
    hdrs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_urls_handles_base64_hxxps_patterns_dedup_malformed_and_magnets() {
        let b64_https = B64_STD.encode("https://cdn.example.org/pack.7z");
        let b64_mag =
            B64_STD.encode("magnet:?xt=urn:btih:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let b64_ftps = B64_STD.encode("ftps://files.example.org/pub/readme.txt");
        let mag_brackets =
            "magnet:?xt=urn:btih:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb&dn=Show[01-03]";

        let raw = format!(
            "Links:\n\
             hxxps://mirror.example.com/ep[01-03].mkv\n\
             hxxps://mirror.example.com/ep02.mkv\n\
             See http://[not-ip]/foo and (https://en.wikipedia.org/wiki/Python_(programming_language)).\n\
             {b64_https} {b64_mag} {b64_ftps}\n\
             {mag_brackets}\n\
             https://outer.example/dl?token={b64_https}"
        );
        let urls = extract_urls(&raw);

        assert!(urls.contains(&"https://mirror.example.com/ep01.mkv".to_string()));
        assert!(urls.contains(&"https://mirror.example.com/ep02.mkv".to_string()));
        assert!(urls.contains(&"https://mirror.example.com/ep03.mkv".to_string()));
        // Deduplicated
        assert_eq!(
            urls.iter()
                .filter(|u| *u == "https://mirror.example.com/ep02.mkv")
                .count(),
            1
        );
        // Malformed bracketed URL skipped without crashing
        assert!(!urls.iter().any(|u| u.contains("[not-ip]")));
        // Balanced parens preserved
        assert!(
            urls.contains(
                &"https://en.wikipedia.org/wiki/Python_(programming_language)".to_string()
            )
        );
        // Base64 URLs decoded (https, magnet, ftps)
        assert!(urls.contains(&"https://cdn.example.org/pack.7z".to_string()));
        assert!(
            urls.contains(
                &"magnet:?xt=urn:btih:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()
            )
        );
        assert!(urls.contains(&"ftps://files.example.org/pub/readme.txt".to_string()));
        // Magnet brackets NOT expanded
        assert!(urls.contains(&mag_brackets.to_string()));
        // Query-embedded base64 did NOT duplicate into an extra standalone entry beyond the standalone one
        assert_eq!(
            urls.iter()
                .filter(|u| *u == "https://cdn.example.org/pack.7z")
                .count(),
            1
        );
    }

    #[test]
    fn unwrap_static_redirects_unwraps_known_and_blocks_ssrf() {
        assert_eq!(
            unwrap_static_redirects(
                "https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Ffile.zip"
            ),
            "https://example.com/file.zip"
        );
        assert_eq!(
            unwrap_static_redirects(
                "https://l.facebook.com/l.php?u=https%3A%2F%2Fcdn.example.org%2Fa.rar"
            ),
            "https://cdn.example.org/a.rar"
        );
        // Remote -> internal SSRF blocked!
        assert!(
            unwrap_static_redirects_checked(
                "https://www.google.com/url?q=http%3A%2F%2F127.0.0.1%3A8080%2Fadmin"
            )
            .is_err()
        );
        assert!(unwrap_static_redirects_checked(
            "https://l.facebook.com/l.php?u=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F"
        )
        .is_err());
    }

    #[test]
    fn adfly_ysmm_decoder_roundtrip_and_invalid() {
        // Construct a clean payload with 16-byte prefix + URL + 16-byte suffix whose Base64 has no digits
        let target = "https://mirror.example.org/archive.zip";
        let payload = format!("AAAAAAAAAAAAAAAA{target}ZZZZZZZZZZZZZZZZ");
        let encoded = B64_STD.encode(payload.as_bytes());
        // Build ysmm assuming we invert the digit-XOR step cleanly by testing a digit-free or self-inverted b64
        let chars: Vec<char> = encoded.chars().collect();
        // Reverse the digit-XOR transform on `chars` so decode_adfly_ysmm recovers `encoded`:
        let mut pre_xor = chars.clone();
        let mut idx = 0usize;
        while idx < pre_xor.len() {
            if let Some(d1) = pre_xor[idx].to_digit(10) {
                let mut j = idx + 1;
                while j < pre_xor.len() {
                    if let Some(d2) = pre_xor[j].to_digit(10) {
                        let s = d1 ^ d2;
                        if s < 10 {
                            pre_xor[idx] = char::from_digit(s, 10).unwrap();
                        }
                        idx = j;
                        break;
                    }
                    j += 1;
                }
            }
            idx += 1;
        }
        let half = pre_xor.len().div_ceil(2);
        let left = &pre_xor[..half];
        let right: Vec<char> = pre_xor[half..].iter().copied().rev().collect();
        let mut ysmm = String::new();
        for k in 0..left.len() {
            ysmm.push(left[k]);
            if k < right.len() {
                ysmm.push(right[k]);
            }
        }
        assert_eq!(decode_adfly_ysmm(&ysmm).as_deref(), Some(target));
        assert_eq!(decode_adfly_ysmm("short"), None);
    }

    #[test]
    fn host_speed_classification_tiers() {
        assert_eq!(
            classify_host_speed("https://rapidgator.net/file/1", true, "http"),
            (0, "debrid")
        );
        assert_eq!(
            classify_host_speed("https://gofile.io/d/abc", false, "http"),
            (1, "fast")
        );
        assert_eq!(
            classify_host_speed("https://files.catbox.moe/abc.png", false, "http"),
            (1, "fast")
        );
        assert_eq!(
            classify_host_speed("https://bunkr.si/f/xyz", false, "http"),
            (1, "fast")
        );
        assert_eq!(
            classify_host_speed("https://example.com/file.zip", false, "http"),
            (2, "standard")
        );
        assert_eq!(
            classify_host_speed("https://rapidgator.net/file/1", false, "http"),
            (3, "throttled")
        );
    }

    #[test]
    fn media_catalog_and_bidirectional_container_codec_sync() {
        let info = serde_json::json!({
            "title": "Sample 4K Clip",
            "duration": 100,
            "thumbnail": "https://i.ytimg.com/vi_webp/dQw4w9WgXcQ/maxresdefault.webp",
            "formats": [
                {"format_id": "313", "ext": "webm", "height": 2160, "fps": 60, "vcodec": "vp9", "acodec": "none", "filesize": 50000000, "vbr": 15000, "protocol": "https"},
                {"format_id": "137", "ext": "mp4", "height": 1080, "fps": 30, "vcodec": "avc1.640028", "acodec": "none", "filesize": 20000000, "vbr": 4500, "protocol": "https"},
                {"format_id": "248", "ext": "webm", "height": 1080, "fps": 30, "vcodec": "vp9", "acodec": "none", "filesize": 18000000, "vbr": 4000, "protocol": "https"},
                {"format_id": "251", "ext": "webm", "vcodec": "none", "acodec": "opus", "filesize": 2000000, "abr": 160, "protocol": "https"},
                {"format_id": "140", "ext": "m4a", "vcodec": "none", "acodec": "mp4a.40.2", "filesize": 1600000, "abr": 128, "protocol": "https"}
            ]
        });

        assert_eq!(
            pick_thumbnail(&info),
            "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg"
        );
        // SSRF thumbnail rejection
        assert_eq!(
            pick_thumbnail(&serde_json::json!({"thumbnail": "http://169.254.169.254/a.png"})),
            ""
        );

        let (vstreams, astreams) = extract_media_catalog(&info);
        assert_eq!(vstreams.len(), 3);
        assert_eq!(astreams.len(), 2);

        let mut item = GrabbedItem::ready(
            "https://youtu.be/dQw4w9WgXcQ".into(),
            "Sample 4K Clip.mp4".into(),
        );
        item.engine = "ytdlp".into();
        item.duration = 100;
        item.media_streams = vstreams;
        item.audio_streams = astreams;
        item.selected_format = "1080p".into();
        resolve_grabbed_media_selection(&mut item, "");
        assert!(item.available_containers.contains(&"mp4".to_string()));
        assert!(item.available_containers.contains(&"webm".to_string()));
        assert!(item.available_codecs.contains(&"vp9".to_string()));
        assert!(item.available_codecs.contains(&"avc1".to_string()));

        // Pick MP4 container -> only avc1 codec remains, paired with m4a audio 140
        item.selected_container = "mp4".into();
        resolve_grabbed_media_selection(&mut item, "container");
        assert_eq!(item.available_codecs, vec!["avc1"]);
        assert_eq!(item.resolved_format_spec, "137+140/137+bestaudio/best");
        assert!(item.filename.ends_with(".mp4"));

        // Switch Codec to vp9 -> bidirectionally aligns container to webm!
        item.selected_codec = "vp9".into();
        resolve_grabbed_media_selection(&mut item, "codec");
        assert_eq!(item.selected_container, "webm");
        assert_eq!(item.resolved_format_spec, "248+251/248+bestaudio/best");
        assert!(item.filename.ends_with(".webm"));

        // Switch to audio_mp3 -> updates category, ext, bitrate, format spec
        item.selected_format = "audio_mp3".into();
        resolve_grabbed_media_selection(&mut item, "format");
        assert_eq!(item.category, "audio");
        assert!(item.filename.ends_with(".mp3"));
        assert_eq!(item.bitrate_kbps, 320);
        assert_eq!(item.resolved_format_spec, "bestaudio/best");
    }

    #[test]
    fn replace_media_ext_respects_215_byte_utf8_limit() {
        let long = format!("{}.mp4", "é".repeat(150));
        let swapped = replace_media_ext(&long, ".webm");
        assert!(swapped.len() <= 215);
        assert!(swapped.ends_with(".webm"));
        // Preserves dotted titles when suffix is not a media ext
        assert_eq!(
            replace_media_ext("v2.0.1 Release", ".mp4"),
            "v2.0.1 Release.mp4"
        );
    }

    #[test]
    fn expand_url_pattern_cartesian_product_and_cap() {
        let expanded = expand_url_pattern("https://cdn.example/s[01-02]e[01-03].mkv", 200);
        assert_eq!(
            expanded,
            vec![
                "https://cdn.example/s01e01.mkv",
                "https://cdn.example/s01e02.mkv",
                "https://cdn.example/s01e03.mkv",
                "https://cdn.example/s02e01.mkv",
                "https://cdn.example/s02e02.mkv",
                "https://cdn.example/s02e03.mkv",
            ]
        );
        // Exceeding cap returns unexpanded original
        let capped = expand_url_pattern("https://cdn.example/f[001-300].bin", 200);
        assert_eq!(capped, vec!["https://cdn.example/f[001-300].bin"]);
    }

    #[test]
    fn normalize_share_url_guards_lookalike_and_injection() {
        assert_eq!(
            normalize_share_url("https://notdropbox.com/s/abc/file.zip?dl=0"),
            "https://notdropbox.com/s/abc/file.zip?dl=0"
        );
        let evil_gd = "https://drive.google.com/open?id=abc%26evil=1";
        assert!(!normalize_share_url(evil_gd).contains("&evil=1"));
        assert_eq!(
            normalize_share_url("https://github.com/N3K0CH1/AetherDL/blob/main/README.md"),
            "https://raw.githubusercontent.com/N3K0CH1/AetherDL/main/README.md"
        );
        assert_eq!(
            normalize_share_url("https://huggingface.co/org/model/blob/main/weights.bin"),
            "https://huggingface.co/org/model/resolve/main/weights.bin"
        );
    }

    #[tokio::test]
    async fn analyze_url_handles_data_magnet_ftp_block_and_ssrf_static_redirect() {
        let mut ctx = ResolverContext {
            allow_magnet_cache: false,
            ..Default::default()
        };

        // Data URI
        let data_items = analyze_url("data:text/plain;base64,SGVsbG8=", &ctx).await;
        assert_eq!(data_items.len(), 1);
        assert_eq!(data_items[0].engine, "data");
        assert_eq!(data_items[0].size_bytes, 5);
        assert_eq!(data_items[0].status, "ready");

        // Magnet URI
        let mag_items = analyze_url(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Ubuntu.iso",
            &ctx,
        )
        .await;
        assert_eq!(mag_items.len(), 1);
        assert_eq!(mag_items[0].engine, "torrent");
        assert_eq!(mag_items[0].filename, "Ubuntu.iso");
        assert_eq!(mag_items[0].status, "ready");

        // Always-Proxy direct FTP block
        ctx.allow_direct_ftp = false;
        let ftp_items = analyze_url("ftp://ftp.example.org/pub/file.iso", &ctx).await;
        assert_eq!(ftp_items.len(), 1);
        assert_eq!(ftp_items[0].status, "error");
        assert!(ftp_items[0].error.contains("Always-Proxy"));

        // Static redirect remote -> internal SSRF blocked
        let ssrf_items = analyze_url(
            "https://www.google.com/url?q=http%3A%2F%2F127.0.0.1%3A8080%2Fsecret",
            &ctx,
        )
        .await;
        assert_eq!(ssrf_items.len(), 1);
        assert_eq!(ssrf_items[0].status, "error");
        assert!(ssrf_items[0].error.contains("Blocked"));

        // Always-Proxy fail-closed static redirect check
        ctx.proxy_required_check = Some(Arc::new(|u| u.contains("proxied.example")));
        let px_items = analyze_url(
            "https://l.facebook.com/l.php?u=https%3A%2F%2Fproxied.example%2Ffile.zip",
            &ctx,
        )
        .await;
        assert_eq!(px_items.len(), 1);
        assert_eq!(px_items[0].status, "error");
        assert!(px_items[0].error.contains("Always-Proxy"));
    }

    #[tokio::test]
    async fn torrent_http_fetch_never_leaks_origin_cookies_cross_site() {
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use crate::bencode::{BencodeValue, bencode};

        // Build a minimal valid .torrent payload
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(4096));
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(b"distro.iso".to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xAB; 20]));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let torrent_bytes = bencode(&BencodeValue::Dict(root));

        // Target server on 127.0.0.1 records every Cookie header it receives
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let leaked_cookies = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let leaked_srv = leaked_cookies.clone();
        let tor_srv = torrent_bytes.clone();

        tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = target_listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                for line in req.lines() {
                    if line.to_ascii_lowercase().starts_with("cookie:") {
                        leaked_srv.lock().push(line.to_string());
                    }
                }
                let is_head = req.starts_with("HEAD ");
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-bittorrent\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    tor_srv.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                if !is_head {
                    let _ = sock.write_all(&tor_srv).await;
                }
            }
        });

        // Origin server on localhost redirects cross-site to 127.0.0.1 (localhost != 127.0.0.1)
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let redirect_loc = format!("http://127.0.0.1:{target_port}/distro.torrent");

        tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = origin_listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {redirect_loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let ctx = ResolverContext {
            allow_magnet_cache: false,
            cookie_header: Some("session=ORIGIN_SECRET_COOKIE".into()),
            ..Default::default()
        };
        let origin_url = format!("http://localhost:{origin_port}/get-torrent");
        let items = analyze_url(&origin_url, &ctx).await;

        assert_eq!(items.len(), 1);
        assert_eq!(items[0].engine, "torrent");
        assert_eq!(items[0].filename, "distro.iso");
        assert!(
            leaked_cookies.lock().is_empty(),
            "origin cookies MUST NOT leak cross-site on .torrent fetch; got {:?}",
            *leaked_cookies.lock()
        );

        // Helper unit check
        assert!(build_torrent_fetch_headers("").is_empty());
        assert_eq!(
            build_torrent_fetch_headers("sid=ok")
                .get("Cookie")
                .map(String::as_str),
            Some("sid=ok")
        );

        // Verify unwrap_redirect_chain returns BlockedInternal on remote -> internal transition
        let blocked = unwrap_redirect_chain(
            "https://www.google.com/url?q=http%3A%2F%2F127.0.0.1%3A8080%2Fsecret",
            &ctx,
        )
        .await;
        assert!(matches!(blocked, Err(ResolverError::BlockedInternal(_))));
    }

    #[test]
    fn expand_url_pattern_caps_bracket_groups_at_eight_against_quadratic_dos() {
        let ok_eight = format!("https://cdn.example/{}.bin", "[1-1]".repeat(8));
        assert_eq!(
            expand_url_pattern(&ok_eight, 200),
            vec!["https://cdn.example/11111111.bin"]
        );

        // 9 groups (and massive repeated [1-1] payload) must bail out immediately without expanding
        let nine = format!("https://cdn.example/{}.bin", "[1-1]".repeat(9));
        assert_eq!(expand_url_pattern(&nine, 200), vec![nine]);

        let dos_payload = format!("https://cdn.example/{}.bin", "[1-1]".repeat(5000));
        assert_eq!(expand_url_pattern(&dos_payload, 200), vec![dos_payload]);
    }

    #[test]
    fn ytdlp_command_keeps_proxy_creds_out_of_argv_clears_env_and_cleans_up_config() {
        let ctx = ResolverContext {
            proxy_url: Some("socks5h://alice:s3cr3t%23pass@proxy.example:1080".into()),
            ..Default::default()
        };
        let (cmd, guard_opt) = build_ytdlp_command(
            Path::new("yt-dlp"),
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            &ctx,
            false,
        )
        .unwrap();
        let std_cmd = cmd.as_std();
        let args: Vec<String> = std_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            !args
                .iter()
                .any(|a| a.contains("s3cr3t") || a.contains("alice") || a == "--proxy"),
            "proxy URL/credentials must NEVER appear in yt-dlp argv: {args:?}"
        );
        let guard = guard_opt.expect("proxied yt-dlp command must create temp config guard");
        let cfg_path = guard.path.clone().expect("proxy config path should be set");
        assert!(args.contains(&"--config-locations".to_string()));
        assert!(args.contains(&cfg_path.to_string_lossy().into_owned()));

        let content = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(content.contains("--proxy 'socks5h://alice:s3cr3t%23pass@proxy.example:1080'"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "yt-dlp temp proxy config must be mode 0o600");
        }

        // All 8 ambient proxy env vars must be explicitly removed
        // (Windows `Command::get_envs()` deduplicates keys case-insensitively; Unix is case-sensitive).
        let envs: Vec<(String, Option<String>)> = std_cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let expected_keys: &[&str] = if cfg!(windows) {
            &["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]
        } else {
            &[
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "NO_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
                "no_proxy",
            ]
        };
        for expected in expected_keys {
            assert!(
                envs.iter().any(|(k, v)| {
                    (if cfg!(windows) {
                        k.eq_ignore_ascii_case(expected)
                    } else {
                        k == expected
                    }) && v.is_none()
                }),
                "expected env_remove({expected}) in {envs:?}"
            );
        }

        drop(guard);
        assert!(
            !cfg_path.exists(),
            "dropping TempYtdlpConfigGuard must delete the temp config file"
        );

        // Loopback target bypasses proxy directly via `--proxy ""` and creates no temp file
        let (loop_cmd, loop_guard) = build_ytdlp_command(
            Path::new("yt-dlp"),
            "http://127.0.0.1:8080/video.mp4",
            &ctx,
            false,
        )
        .unwrap();
        assert!(loop_guard.is_none());
        let loop_args: Vec<String> = loop_cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(loop_args.windows(2).any(|w| w == ["--proxy", ""]));
    }

    #[tokio::test]
    async fn analyzer_clears_cookies_on_cross_site_unwrap_and_share_normalization() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Unit check on helper for static unwrap, dynamic unwrap, and normalize_share_url
        let mut ctx_cross = ResolverContext {
            cookie_header: Some("sid=SECRET".into()),
            ..Default::default()
        };
        clear_cookies_if_cross_site(
            "https://github.com/org/repo/blob/main/a.bin",
            "https://raw.githubusercontent.com/org/repo/main/a.bin",
            &mut ctx_cross,
        );
        assert!(ctx_cross.cookie_header.is_none());

        let mut ctx_same = ResolverContext {
            cookie_header: Some("sid=KEEP".into()),
            ..Default::default()
        };
        clear_cookies_if_cross_site(
            "https://drive.google.com/file/d/abc",
            "https://drive.usercontent.google.com/download?id=abc",
            &mut ctx_same,
        );
        assert_eq!(ctx_same.cookie_header.as_deref(), Some("sid=KEEP"));

        // End-to-end test: localhost static redirector unwrapping to 127.0.0.1 MUST NOT send origin cookies
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let seen_cookies = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let sc_srv = seen_cookies.clone();
        tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = target_listener.accept().await else {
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

        let target_enc = percent_encoding::utf8_percent_encode(
            &format!("http://127.0.0.1:{target_port}/asset.bin"),
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();
        let static_redir_url = format!("http://localhost/redirect?url={target_enc}");
        let ctx = ResolverContext {
            allow_magnet_cache: false,
            cookie_header: Some("session=ORIGIN_SECRET".into()),
            ..Default::default()
        };
        let items = analyze_url(&static_redir_url, &ctx).await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, "ready");
        assert!(
            seen_cookies.lock().is_empty(),
            "cross-site static unwrap MUST NOT leak origin cookies; got {:?}",
            *seen_cookies.lock()
        );
    }

    #[test]
    fn ytdlp_command_fails_closed_on_invalid_proxy_url_and_allows_empty_or_loopback() {
        let remote_url = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";
        for bad_proxy in [
            "://bad-proxy",
            "ftp://proxy.example:21",
            "http://proxy.example:99999",
            "http://proxy.example:0",
            "socks5h://bad host:1080",
        ] {
            let ctx = ResolverContext {
                proxy_url: Some(bad_proxy.into()),
                ..Default::default()
            };
            let Err(err) = build_ytdlp_command(Path::new("yt-dlp"), remote_url, &ctx, false) else {
                panic!("invalid proxy {bad_proxy:?} must fail closed");
            };
            assert!(
                err.contains("Invalid proxy URL configured for yt-dlp"),
                "unexpected error for {bad_proxy:?}: {err}"
            );
        }

        // None or whitespace-only proxy_url still passes `--proxy ""` directly
        for empty_proxy in [None, Some(String::new()), Some("   \t ".to_string())] {
            let ctx = ResolverContext {
                proxy_url: empty_proxy.clone(),
                ..Default::default()
            };
            let (cmd, guard) =
                build_ytdlp_command(Path::new("yt-dlp"), remote_url, &ctx, false).unwrap();
            assert!(guard.is_none());
            let args: Vec<String> = cmd
                .as_std()
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert!(
                args.windows(2).any(|w| w == ["--proxy", ""]),
                "expected `--proxy \"\"` for {empty_proxy:?}, got {args:?}"
            );
        }

        // Loopback target bypasses proxy with `--proxy ""` even if proxy_url is invalid
        let loop_ctx = ResolverContext {
            proxy_url: Some("ftp://bad-proxy:21".into()),
            ..Default::default()
        };
        let (loop_cmd, loop_guard) = build_ytdlp_command(
            Path::new("yt-dlp"),
            "http://127.0.0.1:8080/video.mp4",
            &loop_ctx,
            false,
        )
        .unwrap();
        assert!(loop_guard.is_none());
        let loop_args: Vec<String> = loop_cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(loop_args.windows(2).any(|w| w == ["--proxy", ""]));
    }

    #[tokio::test]
    async fn analyze_url_mega_fails_closed_on_invalid_proxy_url() {
        let ctx = ResolverContext {
            proxy_url: Some("invalid://proxy".into()),
            ..Default::default()
        };
        let items = analyze_url("https://mega.nz/file/abcdefgh#1234567890", &ctx).await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, "error");
        assert_eq!(items[0].engine, "mega");
        assert!(
            items[0].error.contains("Invalid proxy URL configured"),
            "unexpected error: {}",
            items[0].error
        );
    }

    #[test]
    fn extract_static_query_redirect_preserves_signed_url_encoding_and_handles_double_encoded() {
        // Single-encoded signed S3/CDN URL with %2B, %26, %23, and %25 MUST NOT be double-decoded
        let signed = "https://s3.amazonaws.com/bucket/file.zip?X-Amz-Signature=abc%2Bdef&k=1%262&h=a%23b&p=100%25";
        let single_enc =
            percent_encoding::utf8_percent_encode(signed, percent_encoding::NON_ALPHANUMERIC)
                .to_string();
        let fb_redir = format!("https://l.facebook.com/l.php?u={single_enc}");
        assert_eq!(unwrap_static_redirects(&fb_redir), signed);

        // Uppercase scheme single-encoded signed URL also preserves percent-escapes intact
        let upper_signed = "HTTPS://cdn.example.com/dl/file.bin?sig=x%2By&n=a%26b%23c%25d";
        let upper_single_enc =
            percent_encoding::utf8_percent_encode(upper_signed, percent_encoding::NON_ALPHANUMERIC)
                .to_string();
        let google_upper = format!("https://www.google.com/url?q={upper_single_enc}");
        assert_eq!(unwrap_static_redirects(&google_upper), upper_signed);

        // Double-encoded redirect target (https%253A%252F%252F...) still unwraps cleanly
        let double_enc_url = "https://www.google.com/url?q=https%253A%252F%252Fcdn.example.com%252Farchive.zip%253Ftoken%253D42";
        assert_eq!(
            unwrap_static_redirects(double_enc_url),
            "https://cdn.example.com/archive.zip?token=42"
        );

        // Double-encoded uppercase scheme also unwraps cleanly
        let double_enc_upper =
            "https://l.facebook.com/l.php?u=HTTPS%253A%252F%252Fcdn.example.com%252Ffile.iso";
        assert_eq!(
            unwrap_static_redirects(double_enc_upper),
            "HTTPS://cdn.example.com/file.iso"
        );

        // Double-encoded SSRF target still fails closed
        let double_enc_ssrf =
            "https://www.google.com/url?q=http%253A%252F%252F127.0.0.1%253A8080%252Fsecret";
        assert!(matches!(
            unwrap_static_redirects_checked(double_enc_ssrf),
            Err(ResolverError::BlockedInternal(_))
        ));

        // Base64 redirect target still unwraps cleanly
        let b64_target = B64_STD.encode("https://cdn.example.com/b64/file.bin?sig=a%2Bb");
        let b64_enc =
            percent_encoding::utf8_percent_encode(&b64_target, percent_encoding::NON_ALPHANUMERIC)
                .to_string();
        let b64_redir = format!("https://out.reddit.com/r?url={b64_enc}");
        assert_eq!(
            unwrap_static_redirects(&b64_redir),
            "https://cdn.example.com/b64/file.bin?sig=a%2Bb"
        );
    }

    #[tokio::test]
    async fn always_proxy_blocks_ytdlp_mega_redirects_torrent_fetch_scrape_and_debrid() {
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
                        "/tor.torrent" if method == "HEAD" => {
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-bittorrent\r\nAccept-Ranges: bytes\r\nContent-Length: 64\r\nConnection: close\r\n\r\n"
                        }
                        "/tor.torrent" => {
                            "HTTP/1.1 302 Found\r\nLocation: https://third-party.example/real.torrent\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                        _ => {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let loopback_only: crate::ProxyRequiredCheck = Arc::new(|u| !is_loopback_url(u));
        let settings = aether_core::models::AppSettings {
            proxy_bypass_debrid: false,
            debrid_provider: "realdebrid".into(),
            debrid_api_key: "DUMMY_TEST_KEY".into(),
            ..Default::default()
        };
        let ctx = ResolverContext {
            settings,
            proxy_url: None,
            allow_magnet_cache: false,
            proxy_required_check: Some(loopback_only),
            ..Default::default()
        };

        // 1. build_ytdlp_command fails closed under Always-Proxy
        let ytdlp_err = build_ytdlp_command(
            Path::new("yt-dlp"),
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            &ctx,
            false,
        )
        .err()
        .expect("build_ytdlp_command must reject unproxied URL under Always-Proxy");
        assert!(ytdlp_err.contains("Always-Proxy"), "got: {ytdlp_err}");

        // 2. Step 8 media host / analyze_with_ytdlp fails closed with Always-Proxy error
        let yt_items = analyze_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ", &ctx).await;
        assert_eq!(yt_items.len(), 1);
        assert_eq!(yt_items[0].status, "error");
        assert!(
            yt_items[0].error.contains("Always-Proxy"),
            "got: {}",
            yt_items[0].error
        );

        // 3. Step 7 MEGA fails closed with Always-Proxy error
        let mega_items = analyze_url("https://mega.nz/file/abcdefgh#1234567890", &ctx).await;
        assert_eq!(mega_items.len(), 1);
        assert_eq!(mega_items[0].status, "error");
        assert_eq!(mega_items[0].engine, "mega");
        assert!(
            mega_items[0].error.contains("Always-Proxy"),
            "got: {}",
            mega_items[0].error
        );

        // 4. Step 10 Debrid-only host with proxy_bypass_debrid=false fails closed (no real-IP leak to Debrid API)
        let deb_items = analyze_url("https://rapidgator.net/file/abc123/pack.rar", &ctx).await;
        assert_eq!(deb_items.len(), 1);
        assert_eq!(deb_items[0].status, "error");
        assert!(
            deb_items[0].error.contains("Always-Proxy"),
            "got: {}",
            deb_items[0].error
        );

        // 5. Step 13 probe: loopback 302 -> https://third-party.example/file.bin blocked BEFORE requesting target
        let redir_url = format!("http://127.0.0.1:{port}/redir");
        let probe_items = analyze_url(&redir_url, &ctx).await;
        assert_eq!(probe_items.len(), 1);
        assert_eq!(probe_items[0].status, "error");
        assert!(
            probe_items[0].error.contains("Always-Proxy"),
            "expected Always-Proxy error on 302 redirect, got: {}",
            probe_items[0].error
        );

        // 6. Step 14 .torrent GET: HEAD 200 ok on loopback, then GET 302 -> third-party.example blocked (NOT swallowed!)
        let tor_url = format!("http://127.0.0.1:{port}/tor.torrent");
        let tor_items = analyze_url(&tor_url, &ctx).await;
        assert_eq!(tor_items.len(), 1);
        assert_eq!(tor_items[0].status, "error");
        assert!(
            tor_items[0].error.contains("Always-Proxy"),
            "Step 14 .torrent redirect must surface Always-Proxy error instead of falling back; got: {:?}",
            tor_items[0]
        );

        // 7. scrape_download_links blocks loopback 302 -> third-party.example BEFORE requesting target
        let scraped = scrape_download_links(&redir_url, &ctx).await;
        assert_eq!(scraped.len(), 1);
        assert_eq!(scraped[0].status, "error");
        assert!(
            scraped[0].error.contains("Always-Proxy"),
            "scrape_download_links must surface Always-Proxy error, got: {}",
            scraped[0].error
        );

        // 8. Step 7 MEGA fails closed even when mega.nz is excluded in Proxy Hosts Filter
        //    but g.api.mega.co.nz (MEGA_API_URL) still requires a proxy!
        let only_mega_api: crate::ProxyRequiredCheck = Arc::new(|u| u.contains("g.api.mega.co.nz"));
        let ctx_mega_api_only = ResolverContext {
            proxy_url: None,
            allow_magnet_cache: false,
            proxy_required_check: Some(only_mega_api),
            ..Default::default()
        };
        let mega_url = "https://mega.nz/file/abcdefgh#1234567890";
        assert!(!ctx_mega_api_only.check_proxy_required(mega_url));
        assert!(ctx_mega_api_only.check_proxy_required(aether_net::mega::MEGA_API_URL));
        let mega_api_items = analyze_url(mega_url, &ctx_mega_api_only).await;
        assert_eq!(mega_api_items.len(), 1);
        assert_eq!(mega_api_items[0].status, "error");
        assert_eq!(mega_api_items[0].engine, "mega");
        assert!(!mega_api_items[0].can_open_browser);
        assert!(
            mega_api_items[0].error.contains("Always-Proxy"),
            "Step 7 MEGA must block when MEGA_API_URL requires proxy, got: {}",
            mega_api_items[0].error
        );
    }

    #[tokio::test]
    async fn multibyte_utf8_input_never_panics_in_analyze_data_uri_or_analyze_url() {
        // Multi-byte UTF-8 inputs whose byte offset 5 falls mid-codepoint (must NEVER panic!)
        for input in [
            "äöü🔥abc",
            "äöü🔥",
            "🔥äöüdata:text/plain,x",
            "日本語テスト",
        ] {
            let data_items = analyze_data_uri(input);
            assert_eq!(data_items.len(), 1);
            assert_eq!(data_items[0].engine, "data");

            let ctx = ResolverContext {
                allow_magnet_cache: false,
                ..Default::default()
            };
            let _ = analyze_url(input, &ctx).await;
        }

        // Case-insensitive DATA: URI still parses cleanly
        let upper_data = analyze_data_uri("DATA:text/plain;base64,SGVsbG8=");
        assert_eq!(upper_data.len(), 1);
        assert_eq!(upper_data[0].size_bytes, 5);
        assert_eq!(upper_data[0].filename, "embedded_data.txt");
    }

    #[test]
    fn ytdlp_stages_0600_temp_cookies_copy_maps_firefox_forks_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let orig_cookies = dir.path().join("cookies.txt");
        let original_body =
            "# Netscape HTTP Cookie File\n.youtube.com\tTRUE\t/\tTRUE\t0\tSID\tSECRET\n";
        std::fs::write(&orig_cookies, original_body).unwrap();

        let mut ctx = ResolverContext::default();
        ctx.settings.cookies_browser = "file".into();
        ctx.settings.cookies_file = orig_cookies.to_string_lossy().into_owned();

        let (cmd, guard_opt) = build_ytdlp_command(
            Path::new("yt-dlp"),
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            &ctx,
            true,
        )
        .unwrap();
        let guard = guard_opt.expect("cookies_file must create RAII temp staging guard");
        let staged_path = guard
            .staged_cookies_path
            .clone()
            .expect("staged_cookies_path must be populated");
        assert_ne!(
            staged_path, orig_cookies,
            "yt-dlp must receive staged temp copy, NEVER the original cookies.txt path"
        );
        assert_eq!(
            std::fs::read_to_string(&staged_path).unwrap(),
            original_body
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&staged_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "staged cookies.txt copy must be mode 0o600");
        }

        let args: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--cookies" && w[1] == staged_path.to_string_lossy()),
            "expected staged --cookies path in {args:?}"
        );
        assert!(
            !args
                .iter()
                .any(|a| a == orig_cookies.to_string_lossy().as_ref()),
            "original cookies.txt path must never be passed directly to yt-dlp"
        );

        // Simulated yt-dlp mutation of staged copy never touches original cookies.txt
        std::fs::write(&staged_path, "MUTATED_BY_YTDLP").unwrap();
        assert_eq!(
            std::fs::read_to_string(&orig_cookies).unwrap(),
            original_body
        );

        drop(guard);
        assert!(
            !staged_path.exists(),
            "Drop must delete staged temp cookies file"
        );
        assert!(
            orig_cookies.exists(),
            "Original cookies.txt must remain intact"
        );

        // LibreWolf & Waterfox profile mapping -> firefox:<profile_dir>
        let lw_root = dir.path().join("librewolf");
        let prof_dir = lw_root.join("abcd1234.default-default");
        std::fs::create_dir_all(&prof_dir).unwrap();
        std::fs::write(prof_dir.join("cookies.sqlite"), b"sqlite-stub").unwrap();

        let mapped_lw =
            resolve_ytdlp_browser_arg_with_roots("librewolf", std::slice::from_ref(&lw_root))
                .expect("librewolf profile must resolve");
        assert_eq!(mapped_lw, format!("firefox:{}", prof_dir.to_string_lossy()));

        let wf_root = dir.path().join("Waterfox");
        let wf_prof = wf_root.join("Profiles").join("xyz.default-release");
        std::fs::create_dir_all(&wf_prof).unwrap();
        std::fs::write(wf_prof.join("cookies.sqlite"), b"sqlite-stub").unwrap();
        let mapped_wf =
            resolve_ytdlp_browser_arg_with_roots("waterfox", std::slice::from_ref(&wf_root))
                .expect("waterfox Profiles/ subdir must resolve");
        assert_eq!(mapped_wf, format!("firefox:{}", wf_prof.to_string_lossy()));

        // Missing fork profile returns None (never passes invalid "librewolf" / "waterfox")
        let empty_dir = dir.path().join("missing");
        assert_eq!(
            resolve_ytdlp_browser_arg_with_roots("librewolf", std::slice::from_ref(&empty_dir)),
            None
        );
        assert_eq!(
            resolve_ytdlp_browser_arg_with_roots("waterfox", std::slice::from_ref(&empty_dir)),
            None
        );
        assert_eq!(
            resolve_ytdlp_browser_arg_with_roots("firefox", &[]),
            Some("firefox".to_string())
        );
    }

    #[tokio::test]
    async fn read_bounded_pipe_caps_oversized_stdout_and_drains_stderr() {
        let payload = vec![b'A'; 1024];
        let (buf, exceeded) = read_bounded_pipe(&payload[..], 256, false).await.unwrap();
        assert!(exceeded);
        assert_eq!(buf.len(), 256);

        let (buf_ok, exceeded_ok) = read_bounded_pipe(&payload[..], 2048, false).await.unwrap();
        assert!(!exceeded_ok);
        assert_eq!(buf_ok.len(), 1024);

        let (err_buf, err_exceeded) = read_bounded_pipe(&payload[..], 128, true).await.unwrap();
        assert!(err_exceeded);
        assert_eq!(err_buf.len(), 128);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_ytdlp_json_relays_authenticated_socks5_and_strips_ipv6_brackets() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let fake_ytdlp = dir.path().join("fake-ytdlp");
        let capture_file = dir.path().join("captured_cfg.txt");
        let script = format!(
            "#!/bin/sh\n\
             cfg=\"\"\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"--config-locations\" ]; then\n\
                 cfg=\"$2\"\n\
                 shift 2\n\
                 continue\n\
               fi\n\
               shift\n\
             done\n\
             if [ -n \"$cfg\" ] && [ -f \"$cfg\" ]; then\n\
               cat \"$cfg\" > \"{}\"\n\
             fi\n\
             printf '{{\"title\":\"relayed\"}}'\n",
            capture_file.display()
        );
        std::fs::write(&fake_ytdlp, script).unwrap();
        std::fs::set_permissions(&fake_ytdlp, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ctx = ResolverContext {
            proxy_url: Some("socks5h://myuser:s3cr3t%21@[::1]:1080".into()),
            ..Default::default()
        };
        let val = run_ytdlp_json(&fake_ytdlp, "https://example.com/watch?v=1", &ctx, false)
            .await
            .expect("run_ytdlp_json should succeed with relayed authenticated socks5h proxy");
        assert_eq!(val["title"], "relayed");

        let cfg_text = std::fs::read_to_string(&capture_file).unwrap();
        assert!(
            cfg_text.contains("--proxy 'http://aether:") && cfg_text.contains("@127.0.0.1:"),
            "authenticated socks5h proxy must be relayed via LocalSocksHttpRelay, saw: {cfg_text:?}"
        );
        assert!(
            !cfg_text.contains("socks5h://")
                && !cfg_text.contains("myuser")
                && !cfg_text.contains("s3cr3t"),
            "upstream SOCKS5 credentials must never appear in yt-dlp config file, saw: {cfg_text:?}"
        );
    }

    #[test]
    fn json_duration_secs_handles_integers_floats_and_invalid_values() {
        assert_eq!(json_duration_secs(&serde_json::json!(90)), 90);
        assert_eq!(json_duration_secs(&serde_json::json!(123.6)), 124);
        assert_eq!(json_duration_secs(&serde_json::json!(185.7)), 186);
        assert_eq!(json_duration_secs(&serde_json::json!(0.4)), 0);
        assert_eq!(json_duration_secs(&serde_json::json!(-5.5)), 0);
        assert_eq!(json_duration_secs(&serde_json::json!("120")), 0);
        assert_eq!(json_duration_secs(&serde_json::Value::Null), 0);
        assert_eq!(
            serde_json::json!({ "duration": 185.7 })
                .get("duration")
                .map(json_duration_secs)
                .unwrap_or(0),
            186
        );
    }

    #[test]
    fn cookies_browser_allowlist_rejects_injection_and_unknown_tokens() {
        for good in [
            "firefox", "Chrome", "CHROMIUM", "brave", "edge", "opera", "vivaldi", "safari", "whale",
        ] {
            assert_eq!(
                resolve_ytdlp_browser_arg_with_roots(good, &[]),
                Some(good.to_ascii_lowercase()),
                "expected allowlisted browser {good:?} to pass"
            );
        }

        for bad in [
            "firefox:/etc/passwd",
            "chrome+gnomekeyring",
            "firefox/profile",
            "chrome\\profile",
            "-firefox",
            "--exec",
            "firefox::container",
            "unknown_browser",
            "",
            "   ",
        ] {
            assert_eq!(
                resolve_ytdlp_browser_arg_with_roots(bad, &[]),
                None,
                "expected invalid/injection browser token {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn decode_adfly_ysmm_slices_raw_bytes_before_utf8_conversion() {
        // Construct payload with non-UTF-8 0xFF bytes in the 16-byte leading & trailing padding!
        let url = "https://example.org/file/ok";
        let mut raw = vec![0xFFu8; 16];
        raw.extend_from_slice(url.as_bytes());
        raw.extend_from_slice(&[0xFEu8; 16]);
        let b64 = B64_STD.encode(&raw).trim_end_matches('=').to_string();
        let mut chars: Vec<char> = b64.chars().collect();
        // Reverse the digit-XOR pass (only applies to consecutive pairs when XOR < 10)
        // Use all-non-digit test payload or reverse the forward transform:
        // Note: 0xFF*16 encodes to "/+..." (no digits), and we can verify by testing a clean encoding
        // where we invert the digit-XOR pass directly!
        let mut digit_pairs: Vec<(usize, usize)> = Vec::new();
        {
            let mut i = 0usize;
            while i < chars.len() {
                if chars[i].is_ascii_digit() {
                    let mut j = i + 1;
                    while j < chars.len() {
                        if chars[j].is_ascii_digit() {
                            digit_pairs.push((i, j));
                            i = j;
                            break;
                        }
                        j += 1;
                    }
                }
                i += 1;
            }
        }
        for (i, j) in digit_pairs {
            let d1 = chars[i].to_digit(10).unwrap();
            let d2 = chars[j].to_digit(10).unwrap();
            let s = d1 ^ d2;
            if s < 10 {
                chars[i] = char::from_digit(s, 10).unwrap();
            }
        }
        let half = chars.len().div_ceil(2);
        let evens = &chars[..half];
        let odds_rev = &chars[half..];
        let mut ysmm = String::with_capacity(chars.len());
        for idx in 0..chars.len() {
            if idx % 2 == 0 {
                ysmm.push(evens[idx / 2]);
            } else {
                let odd_idx = idx / 2;
                ysmm.push(odds_rev[odds_rev.len() - 1 - odd_idx]);
            }
        }
        assert_eq!(decode_adfly_ysmm(&ysmm).as_deref(), Some(url));
    }

    #[tokio::test]
    async fn analyze_url_blocks_ftp_when_always_proxy_required() {
        let ctx = ResolverContext {
            allow_direct_ftp: true,
            proxy_url: Some("socks5h://127.0.0.1:1080".into()),
            proxy_required_check: Some(std::sync::Arc::new(|u| u.starts_with("ftp://"))),
            ..Default::default()
        };
        let items = analyze_url("ftp://files.example.org/pub/archive.tar.gz", &ctx).await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, "error");
        assert!(items[0].error.contains("Always-Proxy"));
    }

    #[test]
    fn normalize_share_url_handles_www_huggingface_and_onedrive_download_param() {
        assert_eq!(
            normalize_share_url("https://www.huggingface.co/org/repo/blob/main/model.bin"),
            "https://www.huggingface.co/org/repo/resolve/main/model.bin"
        );
        // Existing download=0 must NOT have download=1 appended
        assert_eq!(
            normalize_share_url("https://onedrive.live.com/download?resid=ABC&download=0"),
            "https://onedrive.live.com/download?resid=ABC&download=0"
        );
        assert!(
            normalize_share_url("https://onedrive.live.com/download?resid=ABC")
                .contains("download=1")
        );
        // Batch pattern supports 6-digit tokens and nested brackets
        let expanded_6 = expand_url_pattern("https://example.com/p[000001-000003].bin", 200);
        assert_eq!(expanded_6.len(), 3);
        assert_eq!(expanded_6[0], "https://example.com/p000001.bin");
        assert_eq!(expanded_6[2], "https://example.com/p000003.bin");

        let expanded_nested = expand_url_pattern("https://example.com/[[01-02]].bin", 200);
        assert_eq!(
            expanded_nested,
            vec![
                "https://example.com/[01].bin",
                "https://example.com/[02].bin",
            ]
        );
    }
}
