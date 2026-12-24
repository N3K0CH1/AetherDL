// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

//! Multi-mode HTTP/HTTPS download engine:
//! - **Mode A**: Parallel multi-chunk (1..=32) with `Range` + `If-Range`, strict `206`
//!   `Content-Range` verification, `If-Range` 200 mismatch clean restart, concurrency
//!   step-down (`cur / 2`), and dynamic work-stealing via `ChunkPoolCoordinator`.
//! - **Mode B**: Stream-First dynamic mid-stream splitting (single virgin GET from byte 0
//!   with background tail Range probe -> preallocate & spawn middle workers without ever
//!   wasting single-use tokens).
//! - **Mode C**: Single-stream HTTP with Range resume, HTTP 416 handling, `Content-Disposition`
//!   rename at byte 0, HTML/anti-bot detection, pre-intercept fast-fail & verdict firing,
//!   and live archive encryption inspection on first 8 KiB / last 64 KiB.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aether_core::fs_io::{
    ensure_disk_space, fast_preallocate, is_enospc, part_path, pread_at, safe_replace, safe_unlink,
    unique_target_filename, win_long_fs_path,
};
use aether_core::models::{ChunkState, RouteSpec};
use aether_core::proxy::is_debrid_cdn_url;
use aether_core::quotas::parse_retry_after_header;
use aether_core::security::{is_loopback_url, sanitize_filename};
use futures::future::BoxFuture;
use futures::StreamExt;
use http::Method;
use parking_lot::Mutex;
use tokio::sync::Notify;
use url::Url;

use crate::archives::detect_archive_encryption;
use crate::chunk_pool::{ChunkPoolCoordinator, DynamicSplitPlan};
use crate::client::{
    build_http_client, detect_captcha_or_challenge, is_chrome_tls_host, map_wreq_error,
    mark_chrome_tls_host, origin_referer, parse_content_disposition, parse_content_range,
    parse_content_range_total, parse_strong_etag, same_normalized_origin,
    send_with_redirects_guarded, HttpClientConfig, ManagedCookieJar,
};
use crate::limiter::{SpeedMeter, TokenBucketLimiter};
use crate::{
    host_matches_token, CancelToken, NetError, NetResult, CHUNK_THRESHOLD_BYTES,
    HOST_CAP_TTL_SECONDS, MAX_CHUNKS, MAX_CHUNK_RETRIES, SINGLE_CONNECTION_HOSTS,
};

/// Live transfer progress snapshot emitted by HTTP, MEGA, FTP, and yt-dlp engines.
#[derive(Debug, Clone)]
pub struct ProgressUpdate {
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub speed_bps: f64,
    pub eta_seconds: u64,
    pub chunks: Vec<ChunkState>,
}

pub type ProgressCallback = Arc<dyn Fn(ProgressUpdate) + Send + Sync>;
pub type PreInterceptVerdict = Arc<dyn Fn(bool, &str) + Send + Sync>;
pub type EncryptionDetectedCallback = Arc<dyn Fn(&str) + Send + Sync>;
pub type RefreshUrlCallback =
    Arc<dyn Fn() -> BoxFuture<'static, Option<(String, HashMap<String, String>)>> + Send + Sync>;
pub type RedirectHopGuardCallback = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

// ── Runtime Per-Host Concurrency Cap Table (15-min TTL + AIMD Relaxation) ──────────────────

struct HostCapEntry {
    cap: usize,
    expires_at: Instant,
    set_at: Instant,
}

/// Runtime per-host concurrency cap table with 15-minute TTL and AIMD upward recovery (`cap + 2`).
pub struct RuntimeHostCapTable {
    entries: Mutex<HashMap<String, HostCapEntry>>,
}

impl Default for RuntimeHostCapTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeHostCapTable {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn record_cap(&self, keys: &[&str], max_chunks: usize, ttl_secs: f64) {
        let cap = max_chunks.clamp(1, MAX_CHUNKS);
        let now = Instant::now();
        let exp = now + Duration::from_secs_f64(ttl_secs.max(1.0));
        let mut map = self.entries.lock();
        for raw in keys {
            let k = raw.trim().to_ascii_lowercase();
            if k.is_empty() {
                continue;
            }
            let eff_cap = match map.get(&k) {
                Some(prev) if prev.expires_at > now => prev.cap.min(cap),
                _ => cap,
            };
            map.insert(
                k,
                HostCapEntry {
                    cap: eff_cap,
                    expires_at: exp,
                    set_at: now,
                },
            );
        }
    }

    /// AIMD upward relaxation: after a clean transfer with zero concurrency rejections,
    /// bump older caps by `+2` (clearing completely once `>= MAX_CHUNKS`).
    pub fn record_clean(&self, keys: &[&str]) {
        self.record_clean_with_grace(keys, Duration::from_secs(15));
    }

    pub fn record_clean_with_grace(&self, keys: &[&str], grace: Duration) {
        let now = Instant::now();
        let mut map = self.entries.lock();
        for raw in keys {
            let k = raw.trim().to_ascii_lowercase();
            if k.is_empty() {
                continue;
            }
            let Some(prev) = map.get(&k) else {
                continue;
            };
            if prev.expires_at <= now {
                map.remove(&k);
                continue;
            }
            if now.saturating_duration_since(prev.set_at) < grace {
                continue;
            }
            let new_cap = prev.cap.saturating_add(2);
            if new_cap >= MAX_CHUNKS {
                map.remove(&k);
            } else {
                let capped_exp = prev.expires_at.min(now + Duration::from_secs(300));
                map.insert(
                    k,
                    HostCapEntry {
                        cap: new_cap,
                        expires_at: capped_exp,
                        set_at: now,
                    },
                );
            }
        }
    }

    pub fn get_cap(&self, keys: &[&str]) -> Option<usize> {
        let now = Instant::now();
        let mut map = self.entries.lock();
        let mut best: Option<usize> = None;
        for raw in keys {
            let k = raw.trim().to_ascii_lowercase();
            if k.is_empty() {
                continue;
            }
            if let Some(entry) = map.get(&k) {
                if entry.expires_at <= now {
                    map.remove(&k);
                } else {
                    best = Some(best.map(|b| b.min(entry.cap)).unwrap_or(entry.cap));
                }
            }
        }
        best
    }

    pub fn clear(&self) {
        self.entries.lock().clear();
    }
}

/// Process-wide runtime host concurrency cap table.
pub fn global_host_caps() -> &'static Arc<RuntimeHostCapTable> {
    static GLOBAL: OnceLock<Arc<RuntimeHostCapTable>> = OnceLock::new();
    GLOBAL.get_or_init(|| Arc::new(RuntimeHostCapTable::new()))
}

// ── Options & Outcome Types ────────────────────────────────────────────────────────────────

pub struct HttpDownloadOptions {
    pub download_id: String,
    pub url: String,
    pub orig_url: String,
    pub save_dir: PathBuf,
    pub filename: String,
    pub extra_headers: HashMap<String, String>,
    pub route: RouteSpec,
    pub host_key: String,
    pub desired_chunks: usize,
    pub total_bytes: u64,
    pub supports_range: bool,
    pub saved_chunks: Vec<ChunkState>,
    pub etag: String,
    pub last_modified: String,
    pub expect_file: bool,
    pub is_debrid: bool,
    pub premium_multi_chunk: bool,
    pub prefer_chrome_tls: bool,
    pub limiter: Arc<TokenBucketLimiter>,
    pub pause_token: CancelToken,
    pub cancel_token: CancelToken,
    pub on_progress: Option<ProgressCallback>,
    pub on_preintercept: Option<PreInterceptVerdict>,
    pub on_encryption_detected: Option<EncryptionDetectedCallback>,
    pub on_refresh_url: Option<RefreshUrlCallback>,
    pub redirect_hop_guard: Option<RedirectHopGuardCallback>,
    pub host_caps: Option<Arc<RuntimeHostCapTable>>,
}

impl HttpDownloadOptions {
    pub fn simple(url: impl Into<String>, save_dir: PathBuf, filename: impl Into<String>) -> Self {
        let url_s = url.into();
        Self {
            download_id: aether_core::models::new_short_id(),
            orig_url: url_s.clone(),
            url: url_s,
            save_dir,
            filename: filename.into(),
            extra_headers: HashMap::new(),
            route: RouteSpec::direct(),
            host_key: String::new(),
            desired_chunks: 8,
            total_bytes: 0,
            supports_range: false,
            saved_chunks: Vec::new(),
            etag: String::new(),
            last_modified: String::new(),
            expect_file: true,
            is_debrid: false,
            premium_multi_chunk: false,
            prefer_chrome_tls: true,
            limiter: Arc::new(TokenBucketLimiter::new(0)),
            pause_token: Arc::new(AtomicBool::new(false)),
            cancel_token: Arc::new(AtomicBool::new(false)),
            on_progress: None,
            on_preintercept: None,
            on_encryption_detected: None,
            on_refresh_url: None,
            redirect_hop_guard: None,
            host_caps: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpDownloadOutcome {
    pub final_path: PathBuf,
    pub part_path: PathBuf,
    pub filename: String,
    pub final_url: String,
    pub total_bytes: u64,
    pub downloaded_bytes: u64,
    pub supports_range: bool,
    pub etag: String,
    pub last_modified: String,
    pub chunks: Vec<ChunkState>,
    pub password_protected: bool,
    pub used_multi_chunk: bool,
    pub used_stream_first_split: bool,
}

#[derive(Debug, Clone)]
struct DownshiftSignal {
    status_code: u16,
    preserve_range: bool,
    if_range_mismatch: bool,
    new_total_bytes: u64,
    new_etag: String,
    new_last_modified: String,
}

enum StreamFirstHandoff {
    Completed,
    MultiChunk {
        url: String,
        headers: HashMap<String, String>,
        part_path: PathBuf,
        total_bytes: u64,
        chunks: usize,
    },
    SingleStream {
        url: String,
        headers: HashMap<String, String>,
        part_path: PathBuf,
        supports_range: bool,
    },
}

struct SharedTransferState {
    filename: String,
    part_path: PathBuf,
    final_url: String,
    total_bytes: u64,
    downloaded_bytes: u64,
    supports_range: bool,
    etag: String,
    last_modified: String,
    chunks: Vec<ChunkState>,
    password_protected: bool,
    used_multi_chunk: bool,
    used_stream_first_split: bool,
    verdict_sent: bool,
}

// ── Shared Helper Functions ────────────────────────────────────────────────────────────────

fn url_host(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn is_strict_single_conn_host(opts: &HttpDownloadOptions, cur_url: &str) -> bool {
    if opts.premium_multi_chunk || opts.is_debrid || is_debrid_cdn_url(cur_url) {
        return false;
    }
    let hk = opts.host_key.to_ascii_lowercase();
    if SINGLE_CONNECTION_HOSTS.iter().any(|&h| h == hk) {
        return true;
    }
    for u in [&opts.orig_url, cur_url] {
        let dom = url_host(u);
        if SINGLE_CONNECTION_HOSTS
            .iter()
            .any(|&tok| host_matches_token(&dom, tok))
        {
            return true;
        }
    }
    false
}

fn chunks_valid_for_file(chunks: &[ChunkState], total_bytes: u64, file_size: u64) -> bool {
    if chunks.is_empty() || total_bytes == 0 || file_size != total_bytes {
        return false;
    }
    let mut ordered = chunks.to_vec();
    ordered.sort_by_key(|c| c.start);
    let mut expected = 0u64;
    for ch in &ordered {
        if ch.start != expected || ch.end < ch.start || ch.end >= total_bytes {
            return false;
        }
        let Some(next_expected) = ch.end.checked_add(1) else {
            return false;
        };
        if ch.current < ch.start || ch.current > next_expected {
            return false;
        }
        expected = next_expected;
    }
    expected == total_bytes
}

fn contiguous_prefix_len(chunks: &[ChunkState]) -> u64 {
    let mut ordered = chunks.to_vec();
    ordered.sort_by_key(|c| c.start);
    let mut prefix = 0u64;
    for ch in ordered {
        if ch.start != prefix {
            break;
        }
        prefix = ch.current.max(ch.start);
        if ch.current <= ch.end {
            break;
        }
    }
    prefix
}

fn build_request_headers(url: &str, extra: &HashMap<String, String>) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    let rf = origin_referer(url);
    if !rf.is_empty() {
        out.insert("Referer".into(), rf);
    }
    out.insert("Accept-Encoding".into(), "identity".into());
    for (k, v) in extra {
        let kl = k.to_ascii_lowercase();
        out.retain(|ek, _| ek.to_ascii_lowercase() != kl);
        out.insert(k.clone(), v.clone());
    }
    out
}

/// Build safe follow-up request headers for a post-redirect `final_url` from the initial
/// request's `extra_headers` and the redirect jar's `resolved_cookie_header`.
/// - Always strips any case-variant `Cookie` header from `extra_headers` and only attaches
///   `resolved_cookie_header` if non-empty.
/// - Strips `Authorization`, `Proxy-Authorization`, and `Sec-Fetch-Site` whenever the
///   normalized origin changes (or fails to parse).
fn build_post_redirect_headers(
    orig_url: &str,
    final_url: &str,
    extra_headers: &HashMap<String, String>,
    resolved_cookie_header: &str,
) -> HashMap<String, String> {
    let same_safe_origin = same_normalized_origin(orig_url, final_url);
    let filtered_extra: HashMap<String, String> = extra_headers
        .iter()
        .filter(|(k, _)| {
            if k.eq_ignore_ascii_case("cookie") {
                return false;
            }
            if !same_safe_origin
                && (k.eq_ignore_ascii_case("authorization")
                    || k.eq_ignore_ascii_case("proxy-authorization")
                    || k.eq_ignore_ascii_case("sec-fetch-site"))
            {
                return false;
            }
            true
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut hdrs = build_request_headers(final_url, &filtered_extra);
    hdrs.retain(|k, _| !k.eq_ignore_ascii_case("cookie"));
    if !resolved_cookie_header.is_empty() {
        hdrs.insert("Cookie".into(), resolved_cookie_header.to_string());
    }
    hdrs
}

fn fire_verdict(
    state: &Mutex<SharedTransferState>,
    cb: &Option<PreInterceptVerdict>,
    ok: bool,
    reason: &str,
) {
    let should_fire = {
        let mut st = state.lock();
        if st.verdict_sent {
            false
        } else {
            st.verdict_sent = true;
            true
        }
    };
    if should_fire
        && let Some(f) = cb {
            f(ok, reason);
        }
}

fn check_archive_encryption_and_notify(
    state: &Mutex<SharedTransferState>,
    cb: &Option<EncryptionDetectedCallback>,
    head: &[u8],
    tail: &[u8],
    total_bytes: u64,
) -> Option<bool> {
    let det = detect_archive_encryption(head, tail, total_bytes);
    if det == Some(true) {
        let fname = {
            let mut st = state.lock();
            if st.password_protected {
                return Some(true);
            }
            st.password_protected = true;
            st.filename.clone()
        };
        if let Some(f) = cb {
            f(&fname);
        }
    }
    det
}

async fn read_html_snippet(resp: wreq::Response, max_bytes: usize) -> (String, Option<String>) {
    let status = resp.status().as_u16();
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    let mut stream = resp.bytes_stream();
    while let Some(Ok(chunk)) = stream.next().await {
        let take = (max_bytes - buf.len()).min(chunk.len());
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    let html = String::from_utf8_lossy(&buf).into_owned();
    let challenge = detect_captcha_or_challenge(&html, status);
    let stripped = strip_html_tags(&html);
    let snippet: String = stripped.chars().take(160).collect();
    (snippet, challenge)
}

fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(256));
    let mut in_tag = false;
    let mut last_space = true;
    for ch in input.chars() {
        if ch == '<' {
            in_tag = true;
            continue;
        }
        if ch == '>' {
            in_tag = false;
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if !in_tag {
            if ch.is_whitespace() {
                if !last_space {
                    out.push(' ');
                    last_space = true;
                }
            } else {
                out.push(ch);
                last_space = false;
            }
        }
    }
    out.trim().to_string()
}

fn make_client_for_url(
    url: &str,
    route: &RouteSpec,
    connect_timeout: Duration,
    chrome_tls: bool,
    max_idle: usize,
) -> NetResult<wreq::Client> {
    let mut cfg = HttpClientConfig::for_target(
        url,
        route.proxy_url.as_deref(),
        route.local_address.as_deref(),
    );
    cfg.connect_timeout = connect_timeout;
    cfg.read_timeout = Some(Duration::from_secs(30));
    cfg.chrome_tls = chrome_tls;
    cfg.identity_encoding = true;
    cfg.pool_max_idle_per_host = max_idle;
    build_http_client(&cfg)
}

async fn sleep_interruptible(dur: Duration, stop: impl Fn() -> bool) {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline && !stop() {
        let rem = deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(rem.min(Duration::from_millis(80))).await;
    }
}

fn validate_http_target_against_origin(origin_url: &str, target_url: &str) -> NetResult<()> {
    let effective_origin = if origin_url.trim().is_empty() {
        target_url
    } else {
        origin_url
    };
    aether_core::security::validate_http_redirect(effective_origin, target_url)
        .map(|_| ())
        .map_err(|msg| NetError::permanent_http(403, msg))
}

fn validate_refreshed_http_url(
    origin_url: &str,
    cur_url: &str,
    refreshed_url: &str,
) -> NetResult<()> {
    validate_http_target_against_origin(origin_url, refreshed_url)?;
    if !cur_url.trim().is_empty() {
        aether_core::security::validate_http_redirect(cur_url, refreshed_url)
            .map(|_| ())
            .map_err(|msg| NetError::permanent_http(403, msg))?;
    }
    Ok(())
}

// ── Top-Level HTTP Engine Orchestrator ─────────────────────────────────────────────────────

/// Execute an HTTP/HTTPS download using Mode A (Parallel Multi-Chunk), Mode B (Stream-First
/// Dynamic Mid-Stream Split), or Mode C (Single-Stream HTTP), promoting `.aetherpart`
/// atomically to the final filename on completion.
pub async fn download_http(opts: HttpDownloadOptions) -> NetResult<HttpDownloadOutcome> {
    if let Err(err) = validate_http_target_against_origin(&opts.orig_url, &opts.url) {
        if let Some(ref f) = opts.on_preintercept {
            f(false, &err.to_string());
        }
        return Err(err);
    }
    if let Some(ref guard) = opts.redirect_hop_guard
        && let Err(msg) = guard(&opts.url)
    {
        let err = NetError::ProxyRequired(msg);
        if let Some(ref f) = opts.on_preintercept {
            f(false, &err.to_string());
        }
        return Err(err);
    }

    if let Err(e) = fs::create_dir_all(win_long_fs_path(&opts.save_dir)) {
        let err = NetError::Other(format!("Failed to create save directory: {e}"));
        if let Some(ref f) = opts.on_preintercept {
            f(false, &err.to_string());
        }
        return Err(err);
    }

    let host_caps = opts
        .host_caps
        .clone()
        .unwrap_or_else(|| global_host_caps().clone());

    let clean_filename = sanitize_filename(&opts.filename);
    let candidate_target = opts.save_dir.join(&clean_filename);
    let candidate_part = part_path(&candidate_target);
    let part_exists = win_long_fs_path(&candidate_part).exists();
    let mut resuming = part_exists
        && (!opts.saved_chunks.is_empty()
            || fs::metadata(win_long_fs_path(&candidate_part))
                .map(|m| m.len() > 0)
                .unwrap_or(false));

    let (initial_filename, initial_part_path) = if resuming {
        (clean_filename, candidate_part)
    } else {
        if part_exists
            && let Ok(m) = fs::metadata(win_long_fs_path(&candidate_part))
                && m.len() == 0 {
                    let _ = safe_unlink(&candidate_part);
                }
        let uniq = unique_target_filename(&opts.save_dir, &clean_filename);
        let tp = opts.save_dir.join(&uniq);
        (uniq, part_path(&tp))
    };

    if opts.total_bytes > 0
        && let Err(msg) = ensure_disk_space(
            &opts.save_dir,
            opts.total_bytes,
            if win_long_fs_path(&initial_part_path).exists() {
                Some(&initial_part_path)
            } else {
                None
            },
        )
    {
        let err = NetError::InsufficientDiskSpace(msg);
        if let Some(ref f) = opts.on_preintercept {
            f(false, &err.to_string());
        }
        return Err(err);
    }

    let state = Arc::new(Mutex::new(SharedTransferState {
        filename: initial_filename,
        part_path: initial_part_path.clone(),
        final_url: opts.url.clone(),
        total_bytes: opts.total_bytes,
        downloaded_bytes: 0,
        supports_range: opts.supports_range,
        etag: opts.etag.clone(),
        last_modified: opts.last_modified.clone(),
        chunks: if resuming {
            opts.saved_chunks.clone()
        } else {
            Vec::new()
        },
        password_protected: false,
        used_multi_chunk: false,
        used_stream_first_split: false,
        verdict_sent: false,
    }));

    let desired_clamped = opts.desired_chunks.clamp(1, MAX_CHUNKS);
    let orig_dom = url_host(&opts.orig_url);
    let cur_dom = url_host(&opts.url);
    let eff_chunks = if opts.is_debrid || is_debrid_cdn_url(&opts.url) || desired_clamped <= 1 {
        desired_clamped
    } else {
        match host_caps.get_cap(&[&opts.host_key, &orig_dom, &cur_dom]) {
            Some(cap) => desired_clamped.min(cap).max(1),
            None => desired_clamped,
        }
    };

    let strict_host = is_strict_single_conn_host(&opts, &opts.url);
    let mut has_saved_chunks =
        !state.lock().chunks.is_empty() && win_long_fs_path(&initial_part_path).exists();

    // Upgrade a resumed single-stream Range file to multi-chunk if >= 1 MiB remains
    if resuming
        && !has_saved_chunks
        && opts.supports_range
        && eff_chunks > 1
        && !strict_host
        && opts.total_bytes >= CHUNK_THRESHOLD_BYTES
        && win_long_fs_path(&initial_part_path).exists()
    {
        let existing_sz = fs::metadata(win_long_fs_path(&initial_part_path))
            .map(|m| m.len())
            .unwrap_or(0);
        let rem = opts.total_bytes.saturating_sub(existing_sz);
        if existing_sz > 0 && existing_sz < opts.total_bytes && rem >= CHUNK_THRESHOLD_BYTES {
            let step = rem / eff_chunks as u64;
            let mut upgraded = Vec::with_capacity(eff_chunks);
            for idx in 0..eff_chunks {
                let c_start = if idx == 0 {
                    0
                } else {
                    existing_sz + (idx as u64) * step
                };
                let c_end = if idx == eff_chunks - 1 {
                    opts.total_bytes - 1
                } else {
                    existing_sz + ((idx + 1) as u64) * step - 1
                };
                let c_cur = if idx == 0 { existing_sz } else { c_start };
                upgraded.push(ChunkState {
                    id: idx as u32,
                    start: c_start,
                    end: c_end,
                    current: c_cur,
                });
            }
            state.lock().chunks = upgraded;
            has_saved_chunks = true;
        }
    }

    let use_multi_chunk = eff_chunks > 1
        && opts.total_bytes >= CHUNK_THRESHOLD_BYTES
        && (has_saved_chunks || (opts.supports_range && !resuming && !strict_host));

    // Crash-safe preallocated-to-single downgrade: truncate on disk BEFORE clearing chunks!
    if !use_multi_chunk && has_saved_chunks {
        let saved = state.lock().chunks.clone();
        let mut keep_prefix = contiguous_prefix_len(&saved);
        if win_long_fs_path(&initial_part_path).exists() {
            let disk_sz = fs::metadata(win_long_fs_path(&initial_part_path))
                .map(|m| m.len())
                .unwrap_or(0);
            keep_prefix = keep_prefix.min(disk_sz);
            if keep_prefix > 0 {
                if let Ok(f) = OpenOptions::new()
                    .write(true)
                    .open(win_long_fs_path(&initial_part_path))
                {
                    if f.set_len(keep_prefix).is_err() {
                        keep_prefix = 0;
                        let _ = safe_unlink(&initial_part_path);
                    }
                } else {
                    keep_prefix = 0;
                    let _ = safe_unlink(&initial_part_path);
                }
            } else {
                let _ = safe_unlink(&initial_part_path);
            }
        } else {
            keep_prefix = 0;
        }
        {
            let mut st = state.lock();
            st.chunks.clear();
            st.downloaded_bytes = keep_prefix;
        }
        resuming = keep_prefix > 0 && win_long_fs_path(&initial_part_path).exists();
    }

    let use_stream_first = !use_multi_chunk
        && eff_chunks > 1
        && !resuming
        && (opts.total_bytes == 0
            || (opts.total_bytes >= CHUNK_THRESHOLD_BYTES
                && (!opts.supports_range || strict_host)));

    let run_res: NetResult<()> = if use_multi_chunk {
        tracing::debug!(id = %opts.download_id, chunks = eff_chunks, total = opts.total_bytes, "Starting Mode A multi-chunk HTTP transfer");
        execute_multi_chunk_with_stepdown(
            &opts,
            &state,
            &host_caps,
            opts.url.clone(),
            opts.extra_headers.clone(),
            initial_part_path.clone(),
            opts.total_bytes,
            eff_chunks,
            opts.supports_range,
        )
        .await
    } else if use_stream_first {
        match run_stream_first_http(
            &opts,
            &state,
            &host_caps,
            opts.url.clone(),
            opts.extra_headers.clone(),
            initial_part_path.clone(),
            eff_chunks,
        )
        .await
        {
            Ok(StreamFirstHandoff::Completed) => Ok(()),
            Ok(StreamFirstHandoff::MultiChunk {
                url,
                headers,
                part_path,
                total_bytes,
                chunks,
            }) => {
                execute_multi_chunk_with_stepdown(
                    &opts,
                    &state,
                    &host_caps,
                    url,
                    headers,
                    part_path,
                    total_bytes,
                    chunks,
                    true,
                )
                .await
            }
            Ok(StreamFirstHandoff::SingleStream {
                url,
                headers,
                part_path,
                supports_range,
            }) => {
                run_single_stream_http(
                    &opts,
                    &state,
                    url,
                    headers,
                    part_path,
                    supports_range,
                )
                .await
            }
            Err(e) => Err(e),
        }
    } else {
        run_single_stream_http(
            &opts,
            &state,
            opts.url.clone(),
            opts.extra_headers.clone(),
            initial_part_path.clone(),
            opts.supports_range,
        )
        .await
    };

    if let Err(err) = run_res {
        fire_verdict(&state, &opts.on_preintercept, false, &err.to_string());
        // Clean up empty 0-byte .aetherpart when no multi-chunk progress exists
        let (pp, has_mc) = {
            let st = state.lock();
            (st.part_path.clone(), !st.chunks.is_empty())
        };
        if !has_mc
            && let Ok(m) = fs::metadata(win_long_fs_path(&pp))
                && m.len() == 0 {
                    let _ = safe_unlink(&pp);
                }
        return Err(err);
    }

    if opts.cancel_token.load(Ordering::Acquire) {
        fire_verdict(&state, &opts.on_preintercept, false, "cancelled");
        return Err(NetError::Cancelled);
    }
    if opts.pause_token.load(Ordering::Acquire) {
        fire_verdict(&state, &opts.on_preintercept, false, "paused");
        return Err(NetError::Paused);
    }

    // Atomically promote .aetherpart -> final target file
    let (mut filename, src_part) = {
        let st = state.lock();
        (st.filename.clone(), st.part_path.clone())
    };
    let mut final_path = opts.save_dir.join(&filename);
    if win_long_fs_path(&final_path).exists() && src_part != final_path {
        filename = unique_target_filename(&opts.save_dir, &filename);
        final_path = opts.save_dir.join(&filename);
        state.lock().filename = filename.clone();
    }
    // Re-check cancel/pause immediately before finalizing so concurrent remove cannot race safe_replace
    if opts.cancel_token.load(Ordering::Acquire) {
        fire_verdict(&state, &opts.on_preintercept, false, "cancelled");
        return Err(NetError::Cancelled);
    }
    if opts.pause_token.load(Ordering::Acquire) {
        fire_verdict(&state, &opts.on_preintercept, false, "paused");
        return Err(NetError::Paused);
    }
    safe_replace(&src_part, &final_path)
        .map_err(|e| NetError::Other(format!("Failed to finalize download file: {e}")))?;
    fire_verdict(&state, &opts.on_preintercept, true, "ok");

    let final_size = fs::metadata(win_long_fs_path(&final_path))
        .map(|m| m.len())
        .unwrap_or(0);

    let st = state.lock();
    Ok(HttpDownloadOutcome {
        final_path,
        part_path: src_part,
        filename: st.filename.clone(),
        final_url: st.final_url.clone(),
        total_bytes: if st.total_bytes > 0 {
            st.total_bytes
        } else {
            final_size
        },
        downloaded_bytes: final_size,
        supports_range: st.supports_range,
        etag: st.etag.clone(),
        last_modified: st.last_modified.clone(),
        chunks: st.chunks.clone(),
        password_protected: st.password_protected,
        used_multi_chunk: st.used_multi_chunk,
        used_stream_first_split: st.used_stream_first_split,
    })
}

// ── Mode A: Parallel Multi-Chunk + Concurrency Step-Down + If-Range Restart ────────────────

#[allow(clippy::too_many_arguments)]
async fn execute_multi_chunk_with_stepdown(
    opts: &HttpDownloadOptions,
    state: &Arc<Mutex<SharedTransferState>>,
    host_caps: &Arc<RuntimeHostCapTable>,
    mut mc_url: String,
    mut mc_headers: HashMap<String, String>,
    mc_part: PathBuf,
    mut mc_total: u64,
    initial_chunks: usize,
    mc_supports_range: bool,
) -> NetResult<()> {
    let mut cur_chunks = initial_chunks.clamp(1, MAX_CHUNKS);
    let mut url_refreshed = false;
    let mut if_range_restarts = 0u32;
    let mut last_if_range_total: Option<u64> = None;
    let mut same_total_if_range_count = 0u32;
    let mut fallback_single = false;
    let mut single_preserve_range = mc_supports_range;

    let should_stop = || {
        opts.pause_token.load(Ordering::Relaxed) || opts.cancel_token.load(Ordering::Relaxed)
    };

    while cur_chunks > 1 {
        match run_multi_chunk_once(
            opts,
            state,
            host_caps,
            &mc_url,
            &mc_headers,
            &mc_part,
            mc_total,
            cur_chunks,
        )
        .await
        {
            Ok(()) => {
                if opts.prefer_chrome_tls && !is_loopback_url(&mc_url) {
                    mark_chrome_tls_host(&mc_url);
                }
                return Ok(());
            }
            Err(MultiChunkErr::Net(e)) => return Err(e),
            Err(MultiChunkErr::Downshift(ds)) => {
                single_preserve_range = ds.preserve_range;

                // If-Range 200 OK or Content-Range total mismatch: clean restart!
                if ds.if_range_mismatch {
                    if last_if_range_total == Some(ds.new_total_bytes) {
                        same_total_if_range_count += 1;
                    } else {
                        last_if_range_total = Some(ds.new_total_bytes);
                        same_total_if_range_count = 1;
                    }
                    // Unlink stale .aetherpart BEFORE clearing chunks and checking disk space!
                    safe_unlink(&mc_part).map_err(|e| {
                        NetError::Other(format!("Failed to unlink stale part on If-Range mismatch: {e}"))
                    })?;
                    let part_removed = !win_long_fs_path(&mc_part).exists();
                    if_range_restarts += 1;
                    let exhausted = same_total_if_range_count >= 2 || if_range_restarts >= 2;
                    {
                        let mut st = state.lock();
                        st.chunks.clear();
                        st.downloaded_bytes = 0;
                        st.etag = if exhausted {
                            String::new()
                        } else {
                            ds.new_etag.clone()
                        };
                        st.last_modified = if exhausted {
                            String::new()
                        } else {
                            ds.new_last_modified.clone()
                        };
                        st.total_bytes = ds.new_total_bytes;
                        if exhausted {
                            st.supports_range = false;
                        }
                    }
                    if !exhausted && ds.new_total_bytes >= CHUNK_THRESHOLD_BYTES && part_removed {
                        mc_total = ds.new_total_bytes;
                        ensure_disk_space(&opts.save_dir, mc_total, None)
                            .map_err(NetError::InsufficientDiskSpace)?;
                        continue;
                    }
                    fallback_single = true;
                    single_preserve_range = !exhausted && ds.new_total_bytes > 0 && part_removed;
                    break;
                }

                // Refresh expired temporary host link once on 403/410
                if matches!(ds.status_code, 403 | 410) && !url_refreshed
                    && let Some(ref refresh_cb) = opts.on_refresh_url
                        && let Some((new_u, new_h)) = refresh_cb().await {
                            validate_refreshed_http_url(&opts.orig_url, &mc_url, &new_u)?;
                            if let Some(ref guard) = opts.redirect_hop_guard {
                                guard(&new_u).map_err(NetError::ProxyRequired)?;
                            }
                            url_refreshed = true;
                            if new_u != mc_url {
                                let mut st = state.lock();
                                st.etag.clear();
                                st.last_modified.clear();
                                st.final_url = new_u.clone();
                            }
                            mc_url = new_u;
                            mc_headers = new_h;
                            continue;
                        }

                if ds.status_code == 410 {
                    return Err(NetError::permanent_http(
                        410,
                        "HTTP 410 Gone while downloading",
                    ));
                }

                let saved_chunks = state.lock().chunks.clone();
                let mut keep_prefix = if ds.preserve_range && win_long_fs_path(&mc_part).exists() {
                    contiguous_prefix_len(&saved_chunks)
                } else {
                    0
                };
                let disk_sz = fs::metadata(win_long_fs_path(&mc_part))
                    .map(|m| m.len())
                    .unwrap_or(0);
                let existing_valid =
                    ds.preserve_range && chunks_valid_for_file(&saved_chunks, mc_total, disk_sz);
                let has_non_prefix = saved_chunks
                    .iter()
                    .any(|c| c.current > c.start && c.start >= keep_prefix);

                let dom = url_host(&mc_url);
                let is_server_cap_signal =
                    matches!(ds.status_code, 429 | 503 | 403 | 502 | 200);
                let next_chunks =
                    if ds.status_code == 403 && keep_prefix == 0 && !has_non_prefix {
                        1
                    } else {
                        let next = if ds.preserve_range {
                            (cur_chunks / 2).max(1)
                        } else {
                            1
                        };
                        if is_server_cap_signal {
                            host_caps.record_cap(&[&opts.host_key, &dom], next, HOST_CAP_TTL_SECONDS);
                        }
                        next
                    };

                if ds.preserve_range && next_chunks > 1 && existing_valid && has_non_prefix {
                    cur_chunks = next_chunks;
                    sleep_interruptible(Duration::from_millis(350), should_stop).await;
                    if opts.cancel_token.load(Ordering::Relaxed) {
                        return Err(NetError::Cancelled);
                    }
                    if opts.pause_token.load(Ordering::Relaxed) {
                        return Err(NetError::Paused);
                    }
                    continue;
                }

                let rem_bytes = mc_total.saturating_sub(keep_prefix);
                if ds.preserve_range && next_chunks > 1 && rem_bytes >= CHUNK_THRESHOLD_BYTES {
                    let step = rem_bytes / next_chunks as u64;
                    let mut rebuilt = Vec::with_capacity(next_chunks);
                    for idx in 0..next_chunks {
                        let c_start = if idx == 0 {
                            0
                        } else {
                            keep_prefix + (idx as u64) * step
                        };
                        let c_end = if idx == next_chunks - 1 {
                            mc_total - 1
                        } else {
                            keep_prefix + ((idx + 1) as u64) * step - 1
                        };
                        let c_cur = if idx == 0 { keep_prefix } else { c_start };
                        rebuilt.push(ChunkState {
                            id: idx as u32,
                            start: c_start,
                            end: c_end,
                            current: c_cur,
                        });
                    }
                    {
                        let mut st = state.lock();
                        st.chunks = rebuilt;
                        st.downloaded_bytes = keep_prefix;
                    }
                    cur_chunks = next_chunks;
                    sleep_interruptible(Duration::from_millis(350), should_stop).await;
                    if opts.cancel_token.load(Ordering::Relaxed) {
                        return Err(NetError::Cancelled);
                    }
                    if opts.pause_token.load(Ordering::Relaxed) {
                        return Err(NetError::Paused);
                    }
                    continue;
                }

                // Truncate or unlink before dropping to single-stream
                if keep_prefix > 0 && win_long_fs_path(&mc_part).exists() {
                    keep_prefix = keep_prefix.min(disk_sz);
                    if keep_prefix > 0 {
                        let trunc_ok = OpenOptions::new()
                            .write(true)
                            .open(win_long_fs_path(&mc_part))
                            .and_then(|f| f.set_len(keep_prefix))
                            .is_ok();
                        if !trunc_ok {
                            keep_prefix = 0;
                        }
                    }
                }
                if keep_prefix == 0 {
                    safe_unlink(&mc_part).map_err(|e| {
                        NetError::Other(format!("Failed to unlink preallocated part: {e}"))
                    })?;
                }
                {
                    let mut st = state.lock();
                    st.chunks.clear();
                    st.downloaded_bytes = keep_prefix;
                    if !ds.preserve_range {
                        st.supports_range = false;
                        st.etag.clear();
                        st.last_modified.clear();
                    }
                }
                fallback_single = true;
                break;
            }
        }
    }

    if fallback_single || cur_chunks == 1 {
        run_single_stream_http(
            opts,
            state,
            mc_url,
            mc_headers,
            mc_part,
            single_preserve_range,
        )
        .await?;
    }
    Ok(())
}

enum MultiChunkErr {
    Net(NetError),
    Downshift(DownshiftSignal),
}

#[allow(clippy::too_many_arguments)]
async fn run_multi_chunk_once(
    opts: &HttpDownloadOptions,
    state: &Arc<Mutex<SharedTransferState>>,
    host_caps: &Arc<RuntimeHostCapTable>,
    url: &str,
    extra_headers: &HashMap<String, String>,
    part_path: &Path,
    total_bytes: u64,
    num_chunks: usize,
) -> Result<(), MultiChunkErr> {
    if opts.cancel_token.load(Ordering::Relaxed) {
        return Err(MultiChunkErr::Net(NetError::Cancelled));
    }
    if opts.pause_token.load(Ordering::Relaxed) {
        return Err(MultiChunkErr::Net(NetError::Paused));
    }

    let (saved_chunks, if_range_val) = {
        let st = state.lock();
        let ir = if !st.etag.is_empty() {
            st.etag.clone()
        } else {
            st.last_modified.clone()
        };
        (st.chunks.clone(), ir)
    };

    let part_size = fs::metadata(win_long_fs_path(part_path))
        .map(|m| m.len())
        .unwrap_or(0);
    let mut reuse_chunks = win_long_fs_path(part_path).exists()
        && chunks_valid_for_file(&saved_chunks, total_bytes, part_size);
    if !reuse_chunks && !saved_chunks.is_empty() && part_size > 0 && part_size < total_bytes {
        // Upgraded contiguous prefix chunks
        let first_cur = saved_chunks
            .iter()
            .find(|c| c.start == 0)
            .map(|c| c.current)
            .unwrap_or(0);
        let upper_untouched = saved_chunks
            .iter()
            .filter(|c| c.start > 0)
            .all(|c| c.current == c.start);
        if chunks_valid_for_file(&saved_chunks, total_bytes, total_bytes)
            && first_cur == part_size
            && upper_untouched
        {
            reuse_chunks = true;
        }
    }

    let chunks: Vec<ChunkState> = if reuse_chunks {
        saved_chunks
    } else {
        let step = total_bytes / num_chunks as u64;
        let mut init = Vec::with_capacity(num_chunks);
        for idx in 0..num_chunks {
            let start = (idx as u64) * step;
            let end = if idx == num_chunks - 1 {
                total_bytes - 1
            } else {
                start + step - 1
            };
            init.push(ChunkState {
                id: idx as u32,
                start,
                end,
                current: start,
            });
        }
        state.lock().chunks = init.clone();
        init
    };

    if let Some(parent) = part_path.parent() {
        let _ = fs::create_dir_all(win_long_fs_path(parent));
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(!reuse_chunks)
        .open(win_long_fs_path(part_path))
        .map_err(|e| MultiChunkErr::Net(NetError::Other(format!("Failed to open part: {e}"))))?;

    if let Err(e) = fast_preallocate(&file, total_bytes, false) {
        if !reuse_chunks {
            let _ = file.set_len(0);
            drop(file);
            let _ = safe_unlink(part_path);
            let mut st = state.lock();
            st.chunks.clear();
            st.downloaded_bytes = 0;
        }
        if is_enospc(&e) {
            return Err(MultiChunkErr::Net(NetError::InsufficientDiskSpace(
                "Insufficient disk space preallocating multi-chunk file".into(),
            )));
        }
        return Err(MultiChunkErr::Net(NetError::Other(format!(
            "Preallocate failed: {e}"
        ))));
    }

    let file = Arc::new(file);
    let active_ids: Vec<usize> = chunks
        .iter()
        .enumerate()
        .filter(|(_, c)| c.current <= c.end)
        .map(|(i, _)| i)
        .collect();
    let worker_count = active_ids.len().min(num_chunks);
    let mut initial_workers: Vec<usize> = active_ids.iter().copied().take(worker_count).collect();
    let pending: Vec<usize> = active_ids.iter().copied().skip(worker_count).collect();
    let initial_chunk_count = chunks.len();

    let coord = Arc::new(ChunkPoolCoordinator::new(
        chunks,
        initial_workers.clone(),
        pending,
    ));
    // Pre-bisect if resuming with fewer INCOMPLETE/active chunks than `num_chunks`,
    // registering each newly bisected chunk as a parallel initial worker up to `num_chunks`.
    if reuse_chunks {
        let before = initial_workers.len();
        while coord.incomplete_chunk_count() < num_chunks
            && coord.alive_worker_count() < num_chunks
        {
            if let Some(new_id) = coord.try_bisect_and_claim_worker() {
                initial_workers.push(new_id);
            } else {
                break;
            }
        }
        if initial_workers.len() > before {
            state.lock().chunks = coord.snapshot_chunks();
        }
    }

    state.lock().used_multi_chunk = true;

    let use_chrome =
        opts.prefer_chrome_tls || is_chrome_tls_host(url) || is_chrome_tls_host(&opts.orig_url);
    let client = Arc::new(
        make_client_for_url(
            url,
            &opts.route,
            Duration::from_secs(10),
            use_chrome,
            (num_chunks * 2).max(8),
        )
        .map_err(MultiChunkErr::Net)?,
    );
    let base_hdrs = build_request_headers(url, extra_headers);

    let abort_ev = Arc::new(AtomicBool::new(false));
    let downshift_ev = Arc::new(AtomicBool::new(false));
    let downshift_meta = Arc::new(Mutex::new(DownshiftSignal {
        status_code: 0,
        preserve_range: true,
        if_range_mismatch: false,
        new_total_bytes: 0,
        new_etag: String::new(),
        new_last_modified: String::new(),
    }));
    let healthy_workers = Arc::new(Mutex::new(HashSet::<usize>::new()));
    let ever_healthy = Arc::new(Mutex::new(HashSet::<usize>::new()));
    let rejected_workers = Arc::new(Mutex::new(HashSet::<usize>::new()));
    let peak_healthy = Arc::new(AtomicUsize::new(0));
    let hit_cap = Arc::new(AtomicBool::new(false));
    let bisect_rejected = Arc::new(AtomicBool::new(false));
    let first_206_notify = Arc::new(Notify::new());
    let first_206_flag = Arc::new(AtomicBool::new(false));
    let meter = Arc::new(Mutex::new(SpeedMeter::new()));
    let head_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let head_done = Arc::new(AtomicBool::new(false));
    let tail_ready = Arc::new(AtomicBool::new(false));
    let tail_done = Arc::new(AtomicBool::new(false));
    let last_report = Arc::new(Mutex::new(Instant::now()));

    let active_initial = initial_workers.len();
    let mut handles = Vec::with_capacity(active_initial);

    for worker_id in initial_workers {
        let client = client.clone();
        let file = file.clone();
        let coord = coord.clone();
        let state = state.clone();
        let meter = meter.clone();
        let base_hdrs = base_hdrs.clone();
        let url = url.to_string();
        let if_range_val = if_range_val.clone();
        let proxy_url = if is_loopback_url(&url) {
            None
        } else {
            opts.route.proxy_url.clone()
        };
        let limiter = opts.limiter.clone();
        let pause_tok = opts.pause_token.clone();
        let cancel_tok = opts.cancel_token.clone();
        let abort_ev = abort_ev.clone();
        let downshift_ev = downshift_ev.clone();
        let downshift_meta = downshift_meta.clone();
        let healthy_workers = healthy_workers.clone();
        let ever_healthy = ever_healthy.clone();
        let rejected_workers = rejected_workers.clone();
        let peak_healthy = peak_healthy.clone();
        let hit_cap = hit_cap.clone();
        let bisect_rejected = bisect_rejected.clone();
        let first_206_notify = first_206_notify.clone();
        let first_206_flag = first_206_flag.clone();
        let head_buf = head_buf.clone();
        let head_done = head_done.clone();
        let tail_ready = tail_ready.clone();
        let tail_done = tail_done.clone();
        let last_report = last_report.clone();
        let on_progress = opts.on_progress.clone();
        let on_verdict = opts.on_preintercept.clone();
        let on_enc = opts.on_encryption_detected.clone();
        let redirect_hop_guard = opts.redirect_hop_guard.clone();
        let expect_file = opts.expect_file;

        handles.push(tokio::spawn(async move {
            let chunk_stop = || {
                pause_tok.load(Ordering::Relaxed)
                    || cancel_tok.load(Ordering::Relaxed)
                    || abort_ev.load(Ordering::Relaxed)
                    || downshift_ev.load(Ordering::Relaxed)
            };

            let maybe_check_tail = || {
                if tail_done.load(Ordering::Relaxed) || !tail_ready.load(Ordering::Relaxed) {
                    return;
                }
                let c0_cur = coord.chunk_bounds(0).map(|(_, _, cur)| cur).unwrap_or(0);
                if c0_cur < 8192u64.min(total_bytes) {
                    return;
                }
                if tail_done.swap(true, Ordering::AcqRel) {
                    return;
                }
                let hlen = total_bytes.min(8192) as usize;
                let tlen = total_bytes.min(65536) as usize;
                let mut hs = vec![0u8; hlen];
                let mut ts = vec![0u8; tlen];
                if let (Ok(hn), Ok(tn)) = (
                    pread_at(&file, 0, &mut hs),
                    pread_at(&file, total_bytes.saturating_sub(tlen as u64), &mut ts),
                ) {
                    check_archive_encryption_and_notify(
                        &state,
                        &on_enc,
                        &hs[..hn],
                        &ts[..tn],
                        total_bytes,
                    );
                }
            };

            let mut cur_chunk = Some(worker_id);
            let mut worker_err: Option<NetError> = None;

            while let Some(chunk_idx) = cur_chunk {
                if chunk_stop() {
                    break;
                }

                let mut attempt = 0u32;
                let mut steal_retry = 0u32;
                let mut sole_retry = 0u32;
                let mut yielded = false;

                while let Some((c_start, mut end, mut pos)) = coord.chunk_bounds(chunk_idx) {
                    if pos > end || chunk_stop() {
                        break;
                    }
                    let req_end = end;
                    let mut req_hdrs = base_hdrs.clone();
                    req_hdrs.insert("Range".into(), format!("bytes={pos}-{req_end}"));
                    if !if_range_val.is_empty() && reuse_chunks {
                        req_hdrs.insert("If-Range".into(), if_range_val.clone());
                    }

                    let mut marked_healthy = false;

                    let resp_res = send_with_redirects_guarded(
                        &client,
                        Method::GET,
                        &url,
                        &req_hdrs,
                        true,
                        proxy_url.as_deref(),
                        None,
                        redirect_hop_guard.as_deref(),
                    )
                    .await;

                    let rr = match resp_res {
                        Ok(r) => r,
                        Err(e) if e.is_permanent() || e.is_proxy_transport() => {
                            abort_ev.store(true, Ordering::Release);
                            coord.notify_all();
                            worker_err = Some(e);
                            break;
                        }
                        Err(e) => {
                            let has_healthy = !ever_healthy.lock().is_empty();
                            if has_healthy && !chunk_stop()
                                && coord.yield_chunk_to_peer(worker_id, chunk_idx, true) {
                                    if chunk_idx >= initial_chunk_count {
                                        bisect_rejected.store(true, Ordering::Release);
                                    }
                                    yielded = true;
                                    break;
                                }
                            attempt += 1;
                            if attempt > MAX_CHUNK_RETRIES || chunk_stop() {
                                if coord.yield_chunk_to_peer(worker_id, chunk_idx, has_healthy) {
                                    yielded = true;
                                    break;
                                }
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                worker_err = Some(e);
                                break;
                            }
                            sleep_interruptible(Duration::from_secs(attempt as u64), chunk_stop)
                                .await;
                            continue;
                        }
                    };
                    if chunk_stop() {
                        break;
                    }

                    let status = rr.response.status().as_u16();
                    let hdrs = rr.response.headers();

                    // Quota 509 / 429 with explicit retry header
                    if status == 509
                        || (status == 429
                            && (hdrs.contains_key(http::header::RETRY_AFTER)
                                || hdrs.contains_key("x-mega-time-left")))
                    {
                        let mtl = hdrs.get("x-mega-time-left").and_then(|v| v.to_str().ok());
                        let ra = hdrs.get(http::header::RETRY_AFTER).and_then(|v| v.to_str().ok());
                        let (wait_s, exact) = parse_retry_after_header(mtl, ra);
                        if status == 429 && exact && wait_s < 60.0 {
                            let has_healthy = !ever_healthy.lock().is_empty();
                            if chunk_idx >= initial_chunk_count
                                && coord.yield_chunk_to_peer(worker_id, chunk_idx, has_healthy)
                            {
                                hit_cap.store(true, Ordering::Release);
                                bisect_rejected.store(true, Ordering::Release);
                                yielded = true;
                                break;
                            }
                            if attempt < 2 {
                                attempt += 1;
                                sleep_interruptible(Duration::from_secs_f64(wait_s), chunk_stop)
                                    .await;
                                continue;
                            }
                            if coord.yield_chunk_to_peer(worker_id, chunk_idx, has_healthy) {
                                hit_cap.store(true, Ordering::Release);
                                yielded = true;
                                break;
                            }
                        }
                        abort_ev.store(true, Ordering::Release);
                        coord.notify_all();
                        worker_err = Some(NetError::QuotaCooldown {
                            wait_seconds: wait_s,
                            exact,
                            reason: format!("Host quota / rate limit reached (HTTP {status})"),
                        });
                        break;
                    }

                    // Server concurrency caps (503 / 429 / 403 / 502 / 410)
                    if matches!(status, 503 | 429 | 403 | 502 | 410) && num_chunks > 1 {
                        let was_self_ok = ever_healthy.lock().contains(&worker_id);
                        let sole_survivor = !ever_healthy.lock().is_empty()
                            && !coord.has_other_alive_workers(worker_id);
                        let max_sr = if sole_survivor { 2 } else { 1 };
                        if (was_self_ok || sole_survivor)
                            && steal_retry < max_sr
                            && !chunk_stop()
                        {
                            steal_retry += 1;
                            sleep_interruptible(
                                Duration::from_millis(80 * steal_retry as u64),
                                chunk_stop,
                            )
                            .await;
                            continue;
                        }

                        let already_ok = !ever_healthy.lock().is_empty();
                        if !already_ok && coord.has_other_alive_workers(worker_id) {
                            let all_rej = {
                                let mut rj = rejected_workers.lock();
                                rj.insert(worker_id);
                                rj.len() >= active_initial.max(1)
                            };
                            if !all_rej && !first_206_flag.load(Ordering::Acquire) {
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(350),
                                    first_206_notify.notified(),
                                )
                                .await;
                            }
                        }

                        let now_any_ok = !ever_healthy.lock().is_empty();
                        if coord.yield_chunk_to_peer(worker_id, chunk_idx, now_any_ok) {
                            if matches!(status, 503 | 429 | 403 | 502) {
                                hit_cap.store(true, Ordering::Release);
                            }
                            if chunk_idx >= initial_chunk_count {
                                bisect_rejected.store(true, Ordering::Release);
                            }
                            yielded = true;
                            break;
                        }

                        if now_any_ok
                            && !coord.has_other_alive_workers(worker_id)
                            && sole_retry < 2
                            && !chunk_stop()
                        {
                            sole_retry += 1;
                            sleep_interruptible(
                                Duration::from_millis(100 * sole_retry as u64),
                                chunk_stop,
                            )
                            .await;
                            continue;
                        }

                        if !downshift_ev.swap(true, Ordering::AcqRel) {
                            let mut dm = downshift_meta.lock();
                            dm.status_code = status;
                            dm.preserve_range = true;
                        }
                        coord.notify_all();
                        break;
                    }

                    // HTML gate detection MUST run before 200/206 downshift handlers so an expired
                    // login/challenge HTML page never triggers If-Range unlink or host_caps poisoning.
                    if expect_file && matches!(status, 200 | 206) {
                        let ctype = hdrs
                            .get(http::header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let cdisp = hdrs
                            .get(http::header::CONTENT_DISPOSITION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if ctype.contains("text/html") && !cdisp.contains("attachment") {
                            let (snippet, challenge) = read_html_snippet(rr.response, 4096).await;
                            abort_ev.store(true, Ordering::Release);
                            coord.notify_all();
                            worker_err = Some(NetError::HtmlResponse {
                                status,
                                challenge_detected: challenge,
                                snippet,
                            });
                            break;
                        }
                    }

                    // HTTP 200 OK instead of 206 Partial Content (If-Range mismatch or Range ignored)
                    if status == 200
                        && num_chunks > 1
                        && (pos > 0 || end < total_bytes - 1 || (!if_range_val.is_empty() && reuse_chunks))
                    {
                        if !downshift_ev.swap(true, Ordering::AcqRel) {
                            let mut dm = downshift_meta.lock();
                            let is_ir_200 = !if_range_val.is_empty() && reuse_chunks;
                            dm.status_code = 200;
                            dm.if_range_mismatch = is_ir_200;
                            dm.preserve_range = is_ir_200;
                            if is_ir_200 {
                                dm.new_total_bytes = hdrs
                                    .get(http::header::CONTENT_LENGTH)
                                    .and_then(|v| v.to_str().ok())
                                    .and_then(|s| s.trim().parse::<u64>().ok())
                                    .unwrap_or(0);
                                dm.new_etag = hdrs
                                    .get(http::header::ETAG)
                                    .and_then(|v| v.to_str().ok())
                                    .and_then(parse_strong_etag)
                                    .unwrap_or_default();
                                dm.new_last_modified = hdrs
                                    .get(http::header::LAST_MODIFIED)
                                    .and_then(|v| v.to_str().ok())
                                    .map(|s| s.trim().to_string())
                                    .unwrap_or_default();
                            }
                        }
                        coord.notify_all();
                        break;
                    }

                    if status == 416 {
                        if !downshift_ev.swap(true, Ordering::AcqRel) {
                            let mut dm = downshift_meta.lock();
                            let tot416 = hdrs
                                .get(http::header::CONTENT_RANGE)
                                .and_then(|v| v.to_str().ok())
                                .and_then(parse_content_range_total)
                                .unwrap_or(0);
                            dm.status_code = 416;
                            dm.if_range_mismatch = true;
                            dm.preserve_range = true;
                            dm.new_total_bytes = tot416;
                            dm.new_etag = hdrs
                                .get(http::header::ETAG)
                                .and_then(|v| v.to_str().ok())
                                .and_then(parse_strong_etag)
                                .unwrap_or_default();
                            dm.new_last_modified = hdrs
                                .get(http::header::LAST_MODIFIED)
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.trim().to_string())
                                .unwrap_or_default();
                        }
                        coord.notify_all();
                        break;
                    }

                    if status == 407 && proxy_url.is_some() {
                        abort_ev.store(true, Ordering::Release);
                        coord.notify_all();
                        worker_err = Some(NetError::ProxyTransport(
                            "HTTP 407 Proxy Authentication Required".into(),
                        ));
                        break;
                    }
                    if matches!(status, 400 | 401 | 404 | 410 | 451) {
                        abort_ev.store(true, Ordering::Release);
                        coord.notify_all();
                        worker_err = Some(NetError::permanent_http(
                            status,
                            format!("HTTP {status} on chunk {chunk_idx}"),
                        ));
                        break;
                    }
                    if status != 200 && status != 206 {
                        abort_ev.store(true, Ordering::Release);
                        coord.notify_all();
                        worker_err = Some(NetError::Other(format!(
                            "HTTP {status} on chunk {chunk_idx}"
                        )));
                        break;
                    }

                    // Strict 206 Content-Range start & total verification!
                    if status == 206 {
                        let cr = hdrs
                            .get(http::header::CONTENT_RANGE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let Some((cr_start, _, cr_tot_opt)) = parse_content_range(cr) else {
                            if !downshift_ev.swap(true, Ordering::AcqRel) {
                                let mut dm = downshift_meta.lock();
                                dm.status_code = 206;
                                dm.preserve_range = false;
                            }
                            coord.notify_all();
                            break;
                        };
                        if let Some(cr_tot) = cr_tot_opt
                            && total_bytes > 0 && cr_tot != total_bytes {
                                if !downshift_ev.swap(true, Ordering::AcqRel) {
                                    let mut dm = downshift_meta.lock();
                                    dm.status_code = 206;
                                    dm.if_range_mismatch = true;
                                    dm.preserve_range = true;
                                    dm.new_total_bytes = cr_tot;
                                    dm.new_etag = hdrs
                                        .get(http::header::ETAG)
                                        .and_then(|v| v.to_str().ok())
                                        .and_then(parse_strong_etag)
                                        .unwrap_or_default();
                                    dm.new_last_modified = hdrs
                                        .get(http::header::LAST_MODIFIED)
                                        .and_then(|v| v.to_str().ok())
                                        .map(|s| s.trim().to_string())
                                        .unwrap_or_default();
                                }
                                coord.notify_all();
                                break;
                            }
                        if cr_start != pos {
                            if !downshift_ev.swap(true, Ordering::AcqRel) {
                                let mut dm = downshift_meta.lock();
                                dm.status_code = 206;
                                dm.preserve_range = false;
                            }
                            coord.notify_all();
                            break;
                        }
                    }

                    fire_verdict(&state, &on_verdict, true, "ok");

                    if status == 206 {
                        {
                            let mut hw = healthy_workers.lock();
                            hw.insert(worker_id);
                            let hlen = hw.len();
                            peak_healthy.fetch_max(hlen, Ordering::Relaxed);
                        }
                        ever_healthy.lock().insert(worker_id);
                        first_206_flag.store(true, Ordering::Release);
                        first_206_notify.notify_waiters();
                        state.lock().supports_range = true;
                        marked_healthy = true;
                    }

                    let mut skip_bytes = if status == 200 { pos } else { 0 };
                    let mut wbuf = Vec::with_capacity(256 * 1024);
                    let mut last_flush = Instant::now();
                    let mut cached_bver = coord.bisect_version();
                    let mut stream = rr.response.bytes_stream();
                    let mut stream_err: Option<NetError> = None;

                    while !chunk_stop() {
                        let Some(item) = stream.next().await else {
                            break;
                        };
                        if chunk_stop() {
                            break;
                        }
                        let chunk = match item {
                            Ok(b) => b,
                            Err(e) => {
                                stream_err = Some(map_wreq_error(e, proxy_url.as_deref()));
                                break;
                            }
                        };
                        if chunk.is_empty() {
                            continue;
                        }

                        let mut slice: &[u8] = &chunk;
                        if skip_bytes > 0 {
                            if (slice.len() as u64) <= skip_bytes {
                                skip_bytes -= slice.len() as u64;
                                continue;
                            }
                            slice = &slice[skip_bytes as usize..];
                            skip_bytes = 0;
                        }

                        let cur_bv = coord.bisect_version();
                        if cur_bv != cached_bver {
                            end = coord.chunk_end(chunk_idx);
                            cached_bver = cur_bv;
                        }
                        let buffered_pos = pos + wbuf.len() as u64;
                        if buffered_pos > end {
                            break;
                        }
                        let rem = (end - buffered_pos).saturating_add(1);
                        let take = (slice.len() as u64).min(rem) as usize;
                        if take == 0 {
                            break;
                        }

                        limiter.consume_async(take as u64, chunk_stop).await;
                        if chunk_stop() {
                            break;
                        }

                        wbuf.extend_from_slice(&slice[..take]);
                        let transferred = pos.saturating_sub(c_start) + wbuf.len() as u64;
                        let flush_thresh = limiter.effective_flush_bytes(transferred);
                        if wbuf.len() >= flush_thresh
                            || last_flush.elapsed() >= Duration::from_millis(100)
                            || pos + wbuf.len() as u64 > end
                        {
                            let flush_res = coord.flush_coalesced_buffer(
                                &file,
                                chunk_idx,
                                pos,
                                &mut wbuf,
                                Some(&meter),
                                Some(|prev_pos: u64, written: &[u8]| {
                                    if chunk_idx == 0
                                        && !head_done.load(Ordering::Relaxed)
                                        && prev_pos < 8192
                                    {
                                        let mut hb = head_buf.lock();
                                        if prev_pos == hb.len() as u64 {
                                            let need = 8192usize.saturating_sub(hb.len());
                                            hb.extend_from_slice(&written[..written.len().min(need)]);
                                            if hb.len() >= 64 {
                                                let det = check_archive_encryption_and_notify(
                                                    &state,
                                                    &on_enc,
                                                    &hb,
                                                    &[],
                                                    total_bytes,
                                                );
                                                if det.is_some() || hb.len() >= 8192 {
                                                    head_done.store(true, Ordering::Relaxed);
                                                }
                                            }
                                        } else {
                                            head_done.store(true, Ordering::Relaxed);
                                        }
                                    }
                                }),
                            );
                            match flush_res {
                                Ok((new_pos, new_end, finished)) => {
                                    pos = new_pos;
                                    end = new_end;
                                    last_flush = Instant::now();
                                    if chunk_idx == 0 && pos >= 8192u64.min(total_bytes) {
                                        maybe_check_tail();
                                    }
                                    let mut lr = last_report.lock();
                                    if lr.elapsed() >= Duration::from_millis(120) || finished {
                                        *lr = Instant::now();
                                        drop(lr);
                                        if let Some(ref cb) = on_progress {
                                            let done = coord.total_downloaded();
                                            let bps = meter.lock().sample();
                                            let eta = if total_bytes > done && bps > 1.0 {
                                                ((total_bytes - done) as f64 / bps) as u64
                                            } else {
                                                0
                                            };
                                            cb(ProgressUpdate {
                                                downloaded_bytes: done,
                                                total_bytes,
                                                speed_bps: bps,
                                                eta_seconds: eta,
                                                chunks: coord.snapshot_chunks(),
                                            });
                                        }
                                    }
                                    if finished && end < req_end {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    abort_ev.store(true, Ordering::Release);
                                    coord.notify_all();
                                    stream_err = Some(e);
                                    break;
                                }
                            }
                        }
                    }

                    if !wbuf.is_empty() {
                        match coord.flush_coalesced_buffer::<fn(u64, &[u8])>(
                            &file,
                            chunk_idx,
                            pos,
                            &mut wbuf,
                            Some(&meter),
                            None,
                        ) {
                            Ok((new_pos, _, _)) => {
                                pos = new_pos;
                            }
                            Err(e) => {
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                merge_stream_flush_error(&mut stream_err, e);
                            }
                        }
                    }

                    if marked_healthy {
                        healthy_workers.lock().remove(&worker_id);
                    }

                    if let Some(e) = stream_err {
                        if e.is_permanent() || e.is_proxy_transport() {
                            abort_ev.store(true, Ordering::Release);
                            coord.notify_all();
                            worker_err = Some(e);
                            break;
                        }
                        if chunk_stop() {
                            worker_err = Some(e);
                            break;
                        }
                        attempt += 1;
                        if attempt > MAX_CHUNK_RETRIES {
                            let has_healthy = !ever_healthy.lock().is_empty();
                            if coord.yield_chunk_to_peer(worker_id, chunk_idx, has_healthy) {
                                yielded = true;
                                break;
                            }
                            abort_ev.store(true, Ordering::Release);
                            coord.notify_all();
                            worker_err = Some(e);
                            break;
                        }
                        sleep_interruptible(Duration::from_secs(attempt as u64), chunk_stop).await;
                        continue;
                    }

                    end = coord.chunk_end(chunk_idx);
                    if pos <= end && !chunk_stop() {
                        attempt += 1;
                        if attempt > MAX_CHUNK_RETRIES {
                            abort_ev.store(true, Ordering::Release);
                            coord.notify_all();
                            worker_err = Some(NetError::Other(format!(
                                "Incomplete chunk {chunk_idx} ({} / {} bytes)",
                                pos.saturating_sub(c_start),
                                end.saturating_sub(c_start) + 1
                            )));
                            break;
                        }
                        sleep_interruptible(Duration::from_secs(attempt as u64), chunk_stop).await;
                        continue;
                    }

                    if end == total_bytes - 1 && pos > end {
                        tail_ready.store(true, Ordering::Release);
                        maybe_check_tail();
                    }
                    break;
                }

                if yielded || worker_err.is_some() || chunk_stop() {
                    break;
                }

                let wait_peers = ever_healthy.lock().contains(&worker_id);
                let (next_idx, _, _) = coord
                    .claim_next_chunk_async(
                        worker_id,
                        chunk_stop,
                        || {
                            !bisect_rejected.load(Ordering::Relaxed)
                                && !downshift_ev.load(Ordering::Relaxed)
                                && !abort_ev.load(Ordering::Relaxed)
                                && (!hit_cap.load(Ordering::Relaxed)
                                    || coord.alive_worker_count()
                                        <= peak_healthy.load(Ordering::Relaxed))
                        },
                        wait_peers,
                    )
                    .await;
                cur_chunk = next_idx;
            }

            coord.release_worker(worker_id);
            worker_err
        }));
    }

    let mut errors = Vec::new();
    for h in handles {
        match h.await {
            Ok(Some(e)) => errors.push(e),
            Ok(None) => {}
            Err(je) => errors.push(NetError::Other(format!("Worker join error: {je}"))),
        }
    }

    let final_snap = coord.snapshot_chunks();
    let final_done = coord.total_downloaded();
    {
        let mut st = state.lock();
        st.chunks = final_snap;
        st.downloaded_bytes = final_done;
    }

    if !opts.cancel_token.load(Ordering::Relaxed)
        && let Some(fatal) = take_highest_priority_http_error(&mut errors)
    {
        return Err(MultiChunkErr::Net(fatal));
    }

    if downshift_ev.load(Ordering::Acquire)
        && !opts.cancel_token.load(Ordering::Relaxed)
        && !opts.pause_token.load(Ordering::Relaxed)
    {
        return Err(MultiChunkErr::Downshift(downshift_meta.lock().clone()));
    }

    if opts.cancel_token.load(Ordering::Relaxed) {
        return Err(MultiChunkErr::Net(NetError::Cancelled));
    }
    if opts.pause_token.load(Ordering::Relaxed) {
        return Err(MultiChunkErr::Net(NetError::Paused));
    }

    if !errors.is_empty() {
        return Err(MultiChunkErr::Net(errors.remove(0)));
    }
    if final_done < total_bytes {
        return Err(MultiChunkErr::Net(NetError::Other(format!(
            "Incomplete multi-chunk transfer ({final_done} / {total_bytes} bytes)"
        ))));
    }

    let dom = url_host(url);
    if hit_cap.load(Ordering::Relaxed) {
        let peak = peak_healthy.load(Ordering::Relaxed).max(1);
        host_caps.record_cap(&[&opts.host_key, &dom], peak, HOST_CAP_TTL_SECONDS);
    } else {
        host_caps.record_clean(&[&opts.host_key, &dom]);
    }
    fire_verdict(state, &opts.on_preintercept, true, "ok");
    Ok(())
}

// ── Mode B: Stream-First Dynamic Mid-Stream Splitting ──────────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn run_stream_first_http(
    opts: &HttpDownloadOptions,
    state: &Arc<Mutex<SharedTransferState>>,
    host_caps: &Arc<RuntimeHostCapTable>,
    mut url: String,
    mut extra_headers: HashMap<String, String>,
    mut part_path: PathBuf,
    max_chunks: usize,
) -> NetResult<StreamFirstHandoff> {
    let max_chunks = max_chunks.clamp(1, MAX_CHUNKS);
    let has_verdict = opts.on_preintercept.is_some();
    let conn_timeout = if has_verdict {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(10)
    };
    let use_chrome =
        opts.prefer_chrome_tls || is_chrome_tls_host(&url) || is_chrome_tls_host(&opts.orig_url);
    let mut client0 = Arc::new(make_client_for_url(
        &url,
        &opts.route,
        conn_timeout,
        use_chrome,
        (max_chunks * 2).max(8),
    )?);

    let should_stop = || {
        opts.pause_token.load(Ordering::Relaxed) || opts.cancel_token.load(Ordering::Relaxed)
    };

    let mut attempt = 0u32;
    let mut burst_429 = 0u32;
    let mut url_refreshed = false;

    loop {
        if opts.cancel_token.load(Ordering::Relaxed) {
            return Err(NetError::Cancelled);
        }
        if opts.pause_token.load(Ordering::Relaxed) {
            return Err(NetError::Paused);
        }

        let req_hdrs = build_request_headers(&url, &extra_headers);
        let proxy_url = if is_loopback_url(&url) {
            None
        } else {
            opts.route.proxy_url.clone()
        };
        let rr = match send_with_redirects_guarded(
            &client0,
            Method::GET,
            &url,
            &req_hdrs,
            true,
            proxy_url.as_deref(),
            None,
            opts.redirect_hop_guard.as_deref(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                if opts.cancel_token.load(Ordering::Relaxed) {
                    return Err(NetError::Cancelled);
                }
                if opts.pause_token.load(Ordering::Relaxed)
                    && !e.is_permanent()
                    && !e.is_proxy_transport()
                {
                    return Err(NetError::Paused);
                }
                if e.is_permanent() || e.is_proxy_transport() || has_verdict {
                    return Err(e);
                }
                attempt += 1;
                if attempt > MAX_CHUNK_RETRIES {
                    return Err(e);
                }
                sleep_interruptible(Duration::from_millis(1500 * attempt as u64), should_stop)
                    .await;
                continue;
            }
        };
        if opts.cancel_token.load(Ordering::Relaxed) {
            return Err(NetError::Cancelled);
        }
        if opts.pause_token.load(Ordering::Relaxed) {
            return Err(NetError::Paused);
        }

        let status = rr.response.status().as_u16();
        let hdrs = rr.response.headers();

        if status == 509 {
            let mtl = hdrs.get("x-mega-time-left").and_then(|v| v.to_str().ok());
            let ra = hdrs.get(http::header::RETRY_AFTER).and_then(|v| v.to_str().ok());
            let (wait_s, exact) = parse_retry_after_header(mtl, ra);
            return Err(NetError::QuotaCooldown {
                wait_seconds: wait_s,
                exact,
                reason: "Host quota / rate limit reached (HTTP 509)".into(),
            });
        }
        if status == 429 {
            if has_verdict {
                return Err(NetError::permanent_http(
                    429,
                    "HTTP 429 slot busy during pre-intercept",
                ));
            }
            let mtl = hdrs.get("x-mega-time-left").and_then(|v| v.to_str().ok());
            let ra = hdrs.get(http::header::RETRY_AFTER).and_then(|v| v.to_str().ok());
            let (wait_s, exact) = parse_retry_after_header(mtl, ra);
            if exact && wait_s < 60.0 && burst_429 < 2 {
                burst_429 += 1;
                sleep_interruptible(Duration::from_secs_f64(wait_s), should_stop).await;
                continue;
            }
            return Err(NetError::QuotaCooldown {
                wait_seconds: if exact { wait_s } else { 300.0 },
                exact,
                reason: "Host rate limit reached (HTTP 429)".into(),
            });
        }
        if matches!(status, 403 | 410) && !url_refreshed && !has_verdict
            && let Some(ref refresh_cb) = opts.on_refresh_url
                && let Some((nu, nh)) = refresh_cb().await {
                    validate_refreshed_http_url(&opts.orig_url, &url, &nu)?;
                    if let Some(ref guard) = opts.redirect_hop_guard {
                        guard(&nu).map_err(NetError::ProxyRequired)?;
                    }
                    let prev_url = std::mem::replace(&mut url, nu);
                    if is_loopback_url(&prev_url) != is_loopback_url(&url) {
                        let use_chrome_next = opts.prefer_chrome_tls
                            || is_chrome_tls_host(&url)
                            || is_chrome_tls_host(&opts.orig_url);
                        client0 = Arc::new(make_client_for_url(
                            &url,
                            &opts.route,
                            conn_timeout,
                            use_chrome_next,
                            (max_chunks * 2).max(8),
                        )?);
                    }
                    extra_headers = nh;
                    url_refreshed = true;
                    continue;
                }
        if status == 407 && proxy_url.is_some() {
            return Err(NetError::ProxyTransport(
                "HTTP 407 Proxy Authentication Required".into(),
            ));
        }
        if matches!(status, 400 | 401 | 403 | 404 | 410 | 451) {
            return Err(NetError::permanent_http(
                status,
                format!("HTTP {status} while downloading"),
            ));
        }
        if status >= 400 {
            if status == 503 && has_verdict {
                return Err(NetError::permanent_http(
                    503,
                    "HTTP 503 slot busy during pre-intercept",
                ));
            }
            attempt += 1;
            if attempt > MAX_CHUNK_RETRIES {
                return Err(NetError::Other(format!("HTTP {status} while downloading")));
            }
            sleep_interruptible(Duration::from_millis(1500 * attempt as u64), should_stop).await;
            continue;
        }
        if status != 200 && status != 206 {
            return Err(NetError::Other(format!(
                "Unexpected HTTP {status} while downloading"
            )));
        }

        let raw_cdisp = hdrs
            .get(http::header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if opts.expect_file {
            let ctype = hdrs
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ctype.contains("text/html") && !raw_cdisp.to_ascii_lowercase().contains("attachment")
            {
                let (snippet, challenge) = read_html_snippet(rr.response, 4096).await;
                return Err(NetError::HtmlResponse {
                    status,
                    challenge_detected: challenge,
                    snippet,
                });
            }
        }

        let stream_url = rr.final_url.clone();
        let content_length = hdrs
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let content_range = hdrs
            .get(http::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok());
        let total_bytes =
            resolve_stream_first_total_bytes(status, content_length, content_range)?;

        // Virgin 200/206 file stream confirmed! Fire pre-intercept verdict immediately!
        fire_verdict(state, &opts.on_preintercept, true, "ok");
        let ar_low = hdrs
            .get(http::header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let resp_etag = hdrs
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_strong_etag)
            .unwrap_or_default();
        let resp_lm = hdrs
            .get(http::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        {
            let mut st = state.lock();
            st.final_url = stream_url.clone();
            if total_bytes > 0 {
                st.total_bytes = total_bytes;
            }
            if ar_low.contains("bytes") || status == 206 {
                st.supports_range = true;
            }
            if !resp_etag.is_empty() {
                st.etag = resp_etag;
            }
            if !resp_lm.is_empty() {
                st.last_modified = resp_lm;
            }
            if let Some(cd_name) = parse_content_disposition(&raw_cdisp) {
                let uniq = unique_target_filename(&opts.save_dir, &cd_name);
                let new_part = aether_core::fs_io::part_path(&opts.save_dir.join(&uniq));
                st.filename = uniq;
                st.part_path = new_part.clone();
                part_path = new_part;
            }
        }

        if total_bytes > 0 {
            ensure_disk_space(&opts.save_dir, total_bytes, None)
                .map_err(NetError::InsufficientDiskSpace)?;
        }

        let strict_host = is_strict_single_conn_host(opts, &stream_url);
        let ar_allows_probe = if strict_host {
            ar_low.contains("bytes")
        } else {
            !ar_low.contains("none")
        };
        let can_probe = max_chunks > 1
            && total_bytes >= CHUNK_THRESHOLD_BYTES
            && status == 200
            && ar_allows_probe;

        let file = Arc::new(
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(win_long_fs_path(&part_path))
                .map_err(|e| NetError::Other(format!("Failed to open Stream-First part: {e}")))?,
        );

        let initial_end = if total_bytes > 0 {
            total_bytes - 1
        } else {
            u64::MAX / 2
        };
        let coord = Arc::new(ChunkPoolCoordinator::new(
            vec![ChunkState {
                id: 0,
                start: 0,
                end: initial_end,
                current: 0,
            }],
            [0],
            [],
        ));

        let multi_active = Arc::new(AtomicBool::new(false));
        let probe_rejected = Arc::new(AtomicBool::new(false));
        let probe_server_cap = Arc::new(AtomicBool::new(false));
        let conn0_done = Arc::new(AtomicBool::new(false));
        let probe_settled = Arc::new(Notify::new());
        let abort_ev = Arc::new(AtomicBool::new(false));
        let meter = Arc::new(Mutex::new(SpeedMeter::new()));
        let head_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let head_done = Arc::new(AtomicBool::new(false));
        let last_report = Arc::new(Mutex::new(Instant::now()));
        let worker_errors = Arc::new(Mutex::new(Vec::<NetError>::new()));
        let spawned_workers = Arc::new(Mutex::new(Vec::<tokio::task::JoinHandle<()>>::new()));
        let stream_dom = url_host(&stream_url);

        let stream_hdrs = build_post_redirect_headers(
            &url,
            &stream_url,
            &extra_headers,
            &rr.resolved_cookie_header,
        );

        // Spawn helper closure for middle/stealer workers
        let spawn_range_worker = {
            let client0 = client0.clone();
            let file = file.clone();
            let coord = coord.clone();
            let meter = meter.clone();
            let abort_ev = abort_ev.clone();
            let probe_rejected = probe_rejected.clone();
            let worker_errors = worker_errors.clone();
            let stream_url = stream_url.clone();
            let stream_hdrs = stream_hdrs.clone();
            let proxy_url = proxy_url.clone();
            let limiter = opts.limiter.clone();
            let pause_tok = opts.pause_token.clone();
            let cancel_tok = opts.cancel_token.clone();
            let on_progress = opts.on_progress.clone();
            let last_report = last_report.clone();
            let redirect_hop_guard = opts.redirect_hop_guard.clone();
            let expect_file = opts.expect_file;
            let has_refresh_cb = opts.on_refresh_url.is_some();

            move |wid: usize, initial_cid: Option<usize>| -> tokio::task::JoinHandle<()> {
                let client0 = client0.clone();
                let file = file.clone();
                let coord = coord.clone();
                let meter = meter.clone();
                let abort_ev = abort_ev.clone();
                let probe_rejected = probe_rejected.clone();
                let worker_errors = worker_errors.clone();
                let stream_url = stream_url.clone();
                let stream_hdrs = stream_hdrs.clone();
                let proxy_url = proxy_url.clone();
                let limiter = limiter.clone();
                let pause_tok = pause_tok.clone();
                let cancel_tok = cancel_tok.clone();
                let on_progress = on_progress.clone();
                let last_report = last_report.clone();
                let redirect_hop_guard = redirect_hop_guard.clone();

                tokio::spawn(async move {
                    let w_stop = || {
                        pause_tok.load(Ordering::Relaxed)
                            || cancel_tok.load(Ordering::Relaxed)
                            || abort_ev.load(Ordering::Relaxed)
                    };
                    let mut c_idx = match initial_cid {
                        Some(id) => Some(id),
                        None => {
                            let (nxt, _, _) = coord
                                .claim_next_chunk_async(
                                    wid,
                                    w_stop,
                                    || !probe_rejected.load(Ordering::Relaxed) && !abort_ev.load(Ordering::Relaxed),
                                    true,
                                )
                                .await;
                            nxt
                        }
                    };

                    while let Some(chunk_idx) = c_idx {
                        if w_stop() {
                            break;
                        }
                        let mut attempt_w = 0u32;
                        let mut yielded = false;
                        while let Some((c_start, mut end, mut pos)) = coord.chunk_bounds(chunk_idx) {
                            if pos > end || w_stop() {
                                break;
                            }
                            let req_end = end;
                            let mut hdrs_w = stream_hdrs.clone();
                            hdrs_w.insert("Range".into(), format!("bytes={pos}-{req_end}"));
                            let rr_w = match send_with_redirects_guarded(
                                &client0,
                                Method::GET,
                                &stream_url,
                                &hdrs_w,
                                true,
                                proxy_url.as_deref(),
                                None,
                                redirect_hop_guard.as_deref(),
                            )
                            .await
                            {
                                Ok(r) => r,
                                Err(e) if e.is_permanent() || e.is_proxy_transport() => {
                                    worker_errors.lock().push(e);
                                    abort_ev.store(true, Ordering::Release);
                                    coord.notify_all();
                                    break;
                                }
                                Err(e) => {
                                    if coord.yield_chunk_to_peer(wid, chunk_idx, true) {
                                        yielded = true;
                                        break;
                                    }
                                    attempt_w += 1;
                                    if attempt_w > MAX_CHUNK_RETRIES || w_stop() {
                                        worker_errors.lock().push(e);
                                        abort_ev.store(true, Ordering::Release);
                                        coord.notify_all();
                                        break;
                                    }
                                    sleep_interruptible(
                                        Duration::from_millis(400 * attempt_w as u64),
                                        w_stop,
                                    )
                                    .await;
                                    continue;
                                }
                            };
                            if w_stop() {
                                break;
                            }
                            let st_w = rr_w.response.status().as_u16();
                            let hdrs_w = rr_w.response.headers();

                            // Quota 509 / 429 with explicit retry header
                            if st_w == 509
                                || (st_w == 429
                                    && (hdrs_w.contains_key(http::header::RETRY_AFTER)
                                        || hdrs_w.contains_key("x-mega-time-left")))
                            {
                                let mtl = hdrs_w
                                    .get("x-mega-time-left")
                                    .and_then(|v| v.to_str().ok());
                                let ra = hdrs_w
                                    .get(http::header::RETRY_AFTER)
                                    .and_then(|v| v.to_str().ok());
                                let (wait_s, exact) = parse_retry_after_header(mtl, ra);
                                if st_w == 429 && exact && wait_s < 60.0 {
                                    drop(rr_w);
                                    if w_stop() {
                                        break;
                                    }
                                    if coord.yield_chunk_to_peer(wid, chunk_idx, true) {
                                        yielded = true;
                                        break;
                                    }
                                    if attempt_w < 2 {
                                        attempt_w += 1;
                                        sleep_interruptible(
                                            Duration::from_secs_f64(wait_s),
                                            w_stop,
                                        )
                                        .await;
                                        continue;
                                    }
                                }
                                worker_errors.lock().push(NetError::QuotaCooldown {
                                    wait_seconds: wait_s,
                                    exact,
                                    reason: format!(
                                        "Host quota / rate limit reached (HTTP {st_w})"
                                    ),
                                });
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                break;
                            }

                            if st_w == 407 && proxy_url.is_some() {
                                worker_errors.lock().push(NetError::ProxyTransport(
                                    "HTTP 407 Proxy Authentication Required".into(),
                                ));
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                break;
                            }

                            if matches!(st_w, 503 | 429 | 403 | 502) {
                                if coord.yield_chunk_to_peer(wid, chunk_idx, true) {
                                    yielded = true;
                                    break;
                                }
                                worker_errors
                                    .lock()
                                    .push(NetError::Other(format!("HTTP {st_w} on dynamic chunk {chunk_idx}")));
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                break;
                            }

                            // HTML gate detection MUST run before `st_w != 206` so an expired
                            // login/challenge 200 text/html page fast-fails with HtmlResponse.
                            if expect_file && matches!(st_w, 200 | 206) {
                                let ct = hdrs_w
                                    .get(http::header::CONTENT_TYPE)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                let cd = hdrs_w
                                    .get(http::header::CONTENT_DISPOSITION)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                if ct.contains("text/html") && !cd.contains("attachment") {
                                    let (snip, chal) = read_html_snippet(rr_w.response, 4096).await;
                                    worker_errors.lock().push(NetError::HtmlResponse {
                                        status: st_w,
                                        challenge_detected: chal,
                                        snippet: snip,
                                    });
                                    abort_ev.store(true, Ordering::Release);
                                    coord.notify_all();
                                    break;
                                }
                            }

                            if matches!(st_w, 400 | 401 | 404 | 451)
                                || (st_w == 410 && !has_refresh_cb)
                            {
                                worker_errors.lock().push(NetError::permanent_http(
                                    st_w,
                                    format!("HTTP {st_w} on dynamic chunk {chunk_idx}"),
                                ));
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                break;
                            }

                            if st_w != 206 {
                                worker_errors
                                    .lock()
                                    .push(NetError::Other(format!("HTTP {st_w} on dynamic chunk {chunk_idx}")));
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                break;
                            }
                            let cr_w = rr_w
                                .response
                                .headers()
                                .get(http::header::CONTENT_RANGE)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let cr_ok = matches!(parse_content_range(cr_w), Some((s, _, tot)) if s == pos && tot.map(|t| t == total_bytes).unwrap_or(true));
                            if !cr_ok {
                                worker_errors
                                    .lock()
                                    .push(NetError::Other(format!("Content-Range mismatch on dynamic chunk {chunk_idx}")));
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                break;
                            }

                            let mut wbuf = Vec::with_capacity(256 * 1024);
                            let mut last_f = Instant::now();
                            let mut cached_bv = coord.bisect_version();
                            let mut stream_w = rr_w.response.bytes_stream();
                            let mut s_err: Option<NetError> = None;

                            while !w_stop() {
                                let Some(item) = stream_w.next().await else {
                                    break;
                                };
                                if w_stop() {
                                    break;
                                }
                                let chunk = match item {
                                    Ok(b) => b,
                                    Err(e) => {
                                        s_err = Some(map_wreq_error(e, proxy_url.as_deref()));
                                        break;
                                    }
                                };
                                if chunk.is_empty() {
                                    continue;
                                }
                                let bv = coord.bisect_version();
                                if bv != cached_bv {
                                    end = coord.chunk_end(chunk_idx);
                                    cached_bv = bv;
                                }
                                let bpos = pos + wbuf.len() as u64;
                                if bpos > end {
                                    break;
                                }
                                let rem = (end - bpos).saturating_add(1);
                                let take = (chunk.len() as u64).min(rem) as usize;
                                if take == 0 {
                                    break;
                                }
                                limiter.consume_async(take as u64, w_stop).await;
                                if w_stop() {
                                    break;
                                }
                                wbuf.extend_from_slice(&chunk[..take]);
                                let thresh =
                                    limiter.effective_flush_bytes(pos.saturating_sub(c_start) + wbuf.len() as u64);
                                if wbuf.len() >= thresh
                                    || last_f.elapsed() >= Duration::from_millis(100)
                                    || pos + wbuf.len() as u64 > end
                                {
                                    match coord.flush_coalesced_buffer::<fn(u64, &[u8])>(
                                        &file,
                                        chunk_idx,
                                        pos,
                                        &mut wbuf,
                                        Some(&meter),
                                        None,
                                    ) {
                                        Ok((np, ne, fin)) => {
                                            pos = np;
                                            end = ne;
                                            last_f = Instant::now();
                                            let mut lr = last_report.lock();
                                            if lr.elapsed() >= Duration::from_millis(120) || fin {
                                                *lr = Instant::now();
                                                drop(lr);
                                                if let Some(ref cb) = on_progress {
                                                    let done = coord.total_downloaded();
                                                    let bps = meter.lock().sample();
                                                    let eta = if total_bytes > done && bps > 1.0 {
                                                        ((total_bytes - done) as f64 / bps) as u64
                                                    } else {
                                                        0
                                                    };
                                                    cb(ProgressUpdate {
                                                        downloaded_bytes: done,
                                                        total_bytes,
                                                        speed_bps: bps,
                                                        eta_seconds: eta,
                                                        chunks: coord.snapshot_chunks(),
                                                    });
                                                }
                                            }
                                            if fin && end < req_end {
                                                break;
                                            }
                                        }
                                        Err(e) => {
                                            s_err = Some(e);
                                            break;
                                        }
                                    }
                                }
                            }
                            if !wbuf.is_empty() {
                                match coord.flush_coalesced_buffer::<fn(u64, &[u8])>(
                                    &file,
                                    chunk_idx,
                                    pos,
                                    &mut wbuf,
                                    Some(&meter),
                                    None,
                                ) {
                                    Ok((np, _, _)) => pos = np,
                                    Err(e) => {
                                        merge_stream_flush_error(&mut s_err, e);
                                    }
                                }
                            }
                            if let Some(e) = s_err {
                                worker_errors.lock().push(e);
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                break;
                            }
                            end = coord.chunk_end(chunk_idx);
                            if pos <= end && !w_stop() {
                                attempt_w += 1;
                                if attempt_w <= MAX_CHUNK_RETRIES {
                                    continue;
                                }
                                worker_errors
                                    .lock()
                                    .push(NetError::Other(format!("Incomplete dynamic chunk {chunk_idx}")));
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                            }
                            break;
                        }
                        if yielded || w_stop() {
                            break;
                        }
                        let (nxt, _, _) = coord
                            .claim_next_chunk_async(
                                wid,
                                w_stop,
                                || !probe_rejected.load(Ordering::Relaxed) && !abort_ev.load(Ordering::Relaxed),
                                true,
                            )
                            .await;
                        c_idx = nxt;
                    }
                    coord.release_worker(wid);
                })
            }
        };

        // Background tail Range probe (Connection 1)
        let probe_handle = if can_probe {
            let client0 = client0.clone();
            let file = file.clone();
            let coord = coord.clone();
            let state = state.clone();
            let host_caps = host_caps.clone();
            let multi_active = multi_active.clone();
            let probe_rejected = probe_rejected.clone();
            let probe_server_cap = probe_server_cap.clone();
            let conn0_done = conn0_done.clone();
            let probe_settled = probe_settled.clone();
            let abort_ev = abort_ev.clone();
            let meter = meter.clone();
            let worker_errors = worker_errors.clone();
            let spawned_workers = spawned_workers.clone();
            let spawn_range_worker = spawn_range_worker.clone();
            let stream_url = stream_url.clone();
            let stream_hdrs = stream_hdrs.clone();
            let proxy_url = proxy_url.clone();
            let limiter = opts.limiter.clone();
            let pause_tok = opts.pause_token.clone();
            let cancel_tok = opts.cancel_token.clone();
            let host_key = opts.host_key.clone();
            let stream_dom = stream_dom.clone();
            let redirect_hop_guard = opts.redirect_hop_guard.clone();
            let expect_file = opts.expect_file;

            let tail_size = (total_bytes / max_chunks as u64).max(128 * 1024);
            let last_start = total_bytes.saturating_sub(tail_size);

            Some(tokio::spawn(async move {
                let p_stop = || {
                    pause_tok.load(Ordering::Relaxed)
                        || cancel_tok.load(Ordering::Relaxed)
                        || abort_ev.load(Ordering::Relaxed)
                };
                if last_start < 65536 || p_stop() || conn0_done.load(Ordering::Acquire) {
                    probe_settled.notify_waiters();
                    return;
                }

                let mut hdrs_p = stream_hdrs.clone();
                hdrs_p.insert("Range".into(), format!("bytes={last_start}-{}", total_bytes - 1));
                let rr_p = match send_with_redirects_guarded(
                    &client0,
                    Method::GET,
                    &stream_url,
                    &hdrs_p,
                    true,
                    proxy_url.as_deref(),
                    None,
                    redirect_hop_guard.as_deref(),
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) if matches!(e, NetError::ProxyRequired(_) | NetError::PermanentHttp { .. }) => {
                        worker_errors.lock().push(e);
                        abort_ev.store(true, Ordering::Release);
                        coord.notify_all();
                        probe_settled.notify_waiters();
                        return;
                    }
                    Err(_) => {
                        probe_rejected.store(true, Ordering::Release);
                        probe_settled.notify_waiters();
                        return;
                    }
                };

                let st_p = rr_p.response.status().as_u16();
                let valid_206 = if st_p == 206 {
                    let cr_p = rr_p
                        .response
                        .headers()
                        .get(http::header::CONTENT_RANGE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let ct_p = rr_p
                        .response
                        .headers()
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let cd_p = rr_p
                        .response
                        .headers()
                        .get(http::header::CONTENT_DISPOSITION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let is_html_p =
                        expect_file && ct_p.contains("text/html") && !cd_p.contains("attachment");
                    !is_html_p
                        && matches!(parse_content_range(cr_p), Some((s, _, tot)) if s == last_start && tot.map(|t| t == total_bytes).unwrap_or(true))
                } else {
                    false
                };

                if !valid_206 {
                    probe_rejected.store(true, Ordering::Release);
                    if matches!(st_p, 429 | 503 | 403 | 502 | 200)
                        && !p_stop()
                        && !conn0_done.load(Ordering::Acquire)
                    {
                        probe_server_cap.store(true, Ordering::Release);
                        host_caps.record_cap(&[&host_key, &stream_dom], 1, HOST_CAP_TTL_SECONDS);
                    }
                    probe_settled.notify_waiters();
                    return;
                }

                // Preallocate before atomically registering dynamic split!
                let pos0_now = coord.effective_cursor(0);
                if conn0_done.load(Ordering::Acquire)
                    || p_stop()
                    || pos0_now >= last_start.saturating_sub(65536)
                {
                    probe_settled.notify_waiters();
                    return;
                }
                if let Err(e) = fast_preallocate(&file, total_bytes, false) {
                    if is_enospc(&e) {
                        worker_errors.lock().push(NetError::InsufficientDiskSpace(
                            "Insufficient disk space preallocating dynamic split".into(),
                        ));
                        abort_ev.store(true, Ordering::Release);
                    }
                    probe_settled.notify_waiters();
                    return;
                }

                if p_stop() {
                    probe_settled.notify_waiters();
                    return;
                }
                let Some(DynamicSplitPlan {
                    snapshot: snap,
                    middle_ids,
                    tail_id,
                }) = coord.try_register_dynamic_split(last_start, total_bytes, max_chunks, 65536)
                else {
                    probe_settled.notify_waiters();
                    return;
                };
                multi_active.store(true, Ordering::Release);
                {
                    let mut st = state.lock();
                    st.supports_range = true;
                    st.used_stream_first_split = true;
                    st.used_multi_chunk = true;
                    st.chunks = snap;
                }
                probe_settled.notify_waiters();

                // Launch middle workers
                for mid_id in middle_ids {
                    let h = spawn_range_worker(mid_id, Some(mid_id));
                    spawned_workers.lock().push(h);
                }

                // Stream the already-open tail 206 response directly into `tail_id`!
                let mut pos_p = last_start;
                let mut end_p = total_bytes - 1;
                let req_end_p = total_bytes - 1;
                let mut wbuf_p = Vec::with_capacity(256 * 1024);
                let mut last_fp = Instant::now();
                let mut cached_bvp = coord.bisect_version();
                let mut stream_p = rr_p.response.bytes_stream();

                while !p_stop() {
                    let Some(item) = stream_p.next().await else {
                        break;
                    };
                    if p_stop() {
                        break;
                    }
                    let chunk = match item {
                        Ok(b) => b,
                        Err(_) => break,
                    };
                    if chunk.is_empty() {
                        continue;
                    }
                    let bv = coord.bisect_version();
                    if bv != cached_bvp {
                        end_p = coord.chunk_end(tail_id);
                        cached_bvp = bv;
                    }
                    let bpos = pos_p + wbuf_p.len() as u64;
                    if bpos > end_p {
                        break;
                    }
                    let rem = (end_p - bpos).saturating_add(1);
                    let take = (chunk.len() as u64).min(rem) as usize;
                    if take == 0 {
                        break;
                    }
                    limiter.consume_async(take as u64, p_stop).await;
                    if p_stop() {
                        break;
                    }
                    wbuf_p.extend_from_slice(&chunk[..take]);
                    let thresh = limiter.effective_flush_bytes(
                        pos_p.saturating_sub(last_start) + wbuf_p.len() as u64,
                    );
                    if wbuf_p.len() >= thresh
                        || last_fp.elapsed() >= Duration::from_millis(100)
                        || pos_p + wbuf_p.len() as u64 > end_p
                    {
                        match coord.flush_coalesced_buffer::<fn(u64, &[u8])>(
                            &file,
                            tail_id,
                            pos_p,
                            &mut wbuf_p,
                            Some(&meter),
                            None,
                        ) {
                            Ok((np, ne, fin)) => {
                                pos_p = np;
                                end_p = ne;
                                last_fp = Instant::now();
                                if fin && end_p < req_end_p {
                                    break;
                                }
                            }
                            Err(e) => {
                                worker_errors.lock().push(e);
                                abort_ev.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                }
                if !wbuf_p.is_empty() {
                    match coord.flush_coalesced_buffer::<fn(u64, &[u8])>(
                        &file,
                        tail_id,
                        pos_p,
                        &mut wbuf_p,
                        Some(&meter),
                        None,
                    ) {
                        Ok((np, ne, _)) => {
                            pos_p = np;
                            end_p = ne;
                        }
                        Err(e) => {
                            worker_errors.lock().push(e);
                            abort_ev.store(true, Ordering::Release);
                            coord.notify_all();
                        }
                    }
                }

                // Finish tail or help steal stragglers
                if !p_stop() {
                    if pos_p <= end_p {
                        let h = spawn_range_worker(tail_id, Some(tail_id));
                        spawned_workers.lock().push(h);
                    } else {
                        let h = spawn_range_worker(tail_id, None);
                        spawned_workers.lock().push(h);
                    }
                } else {
                    coord.release_worker(tail_id);
                }
            }))
        } else {
            None
        };

        // Connection 0 streaming loop
        let worker_stop = || should_stop() || abort_ev.load(Ordering::Relaxed);
        let mut pos0 = 0u64;
        let mut waited_probe = false;
        let mut wbuf0 = Vec::with_capacity(256 * 1024);
        let mut last_flush0 = Instant::now();
        let mut cached_bv0 = coord.bisect_version();
        let mut end0 = coord.chunk_end(0);
        let mut stream0 = rr.response.bytes_stream();
        let mut conn0_err: Option<NetError> = None;
        let mut conn0_flush_err: Option<NetError> = None;

        while !opts.cancel_token.load(Ordering::Relaxed)
            && !opts.pause_token.load(Ordering::Relaxed)
            && !worker_stop()
        {
            let Some(item) = stream0.next().await else {
                break;
            };
            if worker_stop() {
                break;
            }
            let chunk = match item {
                Ok(b) => b,
                Err(e) => {
                    let mapped = map_wreq_error(e, proxy_url.as_deref());
                    if mapped.is_permanent() || mapped.is_proxy_transport() {
                        abort_ev.store(true, Ordering::Release);
                        coord.notify_all();
                    }
                    conn0_err = Some(mapped);
                    break;
                }
            };
            if chunk.is_empty() {
                continue;
            }
            let bv = coord.bisect_version();
            if bv != cached_bv0 {
                end0 = coord.chunk_end(0);
                cached_bv0 = bv;
            }
            let bpos = pos0 + wbuf0.len() as u64;
            if bpos > end0 {
                break;
            }
            let rem = (end0 - bpos).saturating_add(1);
            let take = (chunk.len() as u64).min(rem) as usize;
            if take == 0 {
                break;
            }

            opts.limiter.consume_async(take as u64, worker_stop).await;
            if worker_stop() {
                break;
            }

            wbuf0.extend_from_slice(&chunk[..take]);
            let need_probe_wait = can_probe
                && !waited_probe
                && total_bytes < 8 * 1024 * 1024
                && pos0 + wbuf0.len() as u64 >= 65536;
            let thresh = opts.limiter.effective_flush_bytes(pos0 + wbuf0.len() as u64);
            if need_probe_wait
                || wbuf0.len() >= thresh
                || last_flush0.elapsed() >= Duration::from_millis(100)
                || pos0 + wbuf0.len() as u64 > end0
            {
                let flush_res = coord.flush_coalesced_buffer(
                    &file,
                    0,
                    pos0,
                    &mut wbuf0,
                    Some(&meter),
                    Some(|prev_pos0: u64, written0: &[u8]| {
                        if !head_done.load(Ordering::Relaxed) && prev_pos0 < 8192 {
                            let mut hb = head_buf.lock();
                            let need = 8192usize.saturating_sub(hb.len());
                            hb.extend_from_slice(&written0[..written0.len().min(need)]);
                            if hb.len() >= 64 {
                                let det = check_archive_encryption_and_notify(
                                    state,
                                    &opts.on_encryption_detected,
                                    &hb,
                                    &[],
                                    total_bytes,
                                );
                                if det.is_some() || hb.len() >= 8192 {
                                    head_done.store(true, Ordering::Relaxed);
                                }
                            }
                        }
                    }),
                );
                match flush_res {
                    Ok((np, ne, fin)) => {
                        pos0 = np;
                        end0 = ne;
                        last_flush0 = Instant::now();
                        if let Some(ref cb) = opts.on_progress {
                            let mut lr = last_report.lock();
                            if lr.elapsed() >= Duration::from_millis(120) || fin {
                                *lr = Instant::now();
                                drop(lr);
                                let done = coord.total_downloaded();
                                let bps = meter.lock().sample();
                                let eta = if total_bytes > done && bps > 1.0 {
                                    ((total_bytes - done) as f64 / bps) as u64
                                } else {
                                    0
                                };
                                cb(ProgressUpdate {
                                    downloaded_bytes: done,
                                    total_bytes,
                                    speed_bps: bps,
                                    eta_seconds: eta,
                                    chunks: if multi_active.load(Ordering::Relaxed) {
                                        coord.snapshot_chunks()
                                    } else {
                                        Vec::new()
                                    },
                                });
                            }
                        }
                        if fin {
                            break;
                        }
                        if need_probe_wait {
                            waited_probe = true;
                            let _ = tokio::time::timeout(
                                Duration::from_millis(60),
                                probe_settled.notified(),
                            )
                            .await;
                        }
                    }
                    Err(e) => {
                        abort_ev.store(true, Ordering::Release);
                        coord.notify_all();
                        conn0_flush_err = Some(e);
                        break;
                    }
                }
            }
        }
        if conn0_flush_err.is_none() && !wbuf0.is_empty() {
            match coord.flush_coalesced_buffer::<fn(u64, &[u8])>(
                &file,
                0,
                pos0,
                &mut wbuf0,
                Some(&meter),
                None,
            ) {
                Ok((np, ne, _)) => {
                    pos0 = np;
                    end0 = ne;
                }
                Err(e) => {
                    abort_ev.store(true, Ordering::Release);
                    coord.notify_all();
                    conn0_flush_err = Some(e);
                }
            }
        }
        drop(stream0);
        conn0_done.store(true, Ordering::Release);
        // Atomically close chunk 0 against future splits under inner.lock() and read whether split succeeded!
        let split_active = coord.close_chunk0_dynamic_split();

        // If multi-chunk split became active, let Connection 0 help finish/steal stragglers!
        if split_active && !worker_stop() {
            let h0 = if conn0_err.is_some() || pos0 <= end0 {
                conn0_err = None;
                spawn_range_worker(0, Some(0))
            } else {
                spawn_range_worker(0, None)
            };
            spawned_workers.lock().push(h0);
        } else {
            coord.release_worker(0);
        }

        if let Some(mut ph) = probe_handle {
            if split_active {
                let _ = ph.await;
            } else if tokio::time::timeout(Duration::from_millis(150), &mut ph)
                .await
                .is_err()
            {
                // Abort and await probe task to full termination BEFORE truncating/renaming .aetherpart!
                ph.abort();
                let _ = ph.await;
            }
        }

        loop {
            let batch: Vec<_> = {
                let mut sw = spawned_workers.lock();
                sw.drain(..).collect()
            };
            if batch.is_empty() {
                break;
            }
            for h in batch {
                let _ = h.await;
            }
        }

        let is_mc = split_active;
        let final_done = coord.total_downloaded();
        let final_chunks = if is_mc {
            coord.snapshot_chunks()
        } else {
            Vec::new()
        };

        if !is_mc {
            let _ = file.set_len(final_done);
        }
        drop(file);

        {
            let mut st = state.lock();
            st.downloaded_bytes = final_done;
            if total_bytes > 0 {
                st.total_bytes = total_bytes;
            }
            st.chunks = final_chunks.clone();
        }

        let mut errs =
            collect_stream_first_errors(&worker_errors, conn0_flush_err, &mut conn0_err);
        if let Some(err) = resolve_stream_first_fatal_or_stop(
            &mut errs,
            opts.cancel_token.load(Ordering::Relaxed),
            opts.pause_token.load(Ordering::Relaxed),
        ) {
            return Err(err);
        }
        if !errs.is_empty() {
            if is_mc && total_bytes > 0 {
                return Ok(StreamFirstHandoff::MultiChunk {
                    url: stream_url,
                    headers: stream_hdrs,
                    part_path,
                    total_bytes,
                    chunks: max_chunks.min(final_chunks.len().max(2)),
                });
            }
            return Err(errs.remove(0));
        }
        if !is_mc && (conn0_err.is_some() || (total_bytes > 0 && final_done < total_bytes)) {
            if probe_server_cap.load(Ordering::Relaxed) {
                host_caps.record_cap(&[&opts.host_key, &stream_dom], 1, HOST_CAP_TTL_SECONDS);
            }
            return Ok(StreamFirstHandoff::SingleStream {
                url: stream_url,
                headers: stream_hdrs,
                part_path,
                supports_range: ar_low.contains("bytes") || status == 206,
            });
        }
        if is_mc && total_bytes > 0 && final_done < total_bytes {
            return Ok(StreamFirstHandoff::MultiChunk {
                url: stream_url,
                headers: stream_hdrs,
                part_path,
                total_bytes,
                chunks: max_chunks.min(final_chunks.len().max(2)),
            });
        }
        if is_mc {
            host_caps.record_clean(&[&opts.host_key, &stream_dom]);
        }
        return Ok(StreamFirstHandoff::Completed);
    }
}

// ── Mode C: Single-Stream HTTP with Range Resume, HTTP 416, CD Rename & HTML Gate ──────────

fn is_http_fatal_or_policy_error(e: &NetError) -> bool {
    matches!(
        e,
        NetError::QuotaCooldown { .. }
            | NetError::InsufficientDiskSpace(_)
            | NetError::ProxyRequired(_)
            | NetError::PermanentHttp { .. }
            | NetError::HtmlResponse { .. }
            | NetError::ProxyTransport(_)
    )
}

fn merge_stream_flush_error(current: &mut Option<NetError>, flush_err: NetError) {
    if current.is_none() || is_http_fatal_or_policy_error(&flush_err) {
        *current = Some(flush_err);
    }
}

fn take_highest_priority_http_error(errs: &mut Vec<NetError>) -> Option<NetError> {
    for pred in [
        (|e: &NetError| matches!(e, NetError::QuotaCooldown { .. })) as fn(&NetError) -> bool,
        |e: &NetError| matches!(e, NetError::InsufficientDiskSpace(_)),
        |e: &NetError| matches!(e, NetError::ProxyRequired(_)),
        |e: &NetError| matches!(e, NetError::PermanentHttp { .. }),
        |e: &NetError| matches!(e, NetError::HtmlResponse { .. }),
        |e: &NetError| matches!(e, NetError::ProxyTransport(_)),
    ] {
        if let Some(idx) = errs.iter().position(pred) {
            return Some(errs.swap_remove(idx));
        }
    }
    None
}

fn collect_stream_first_errors(
    worker_errors: &Mutex<Vec<NetError>>,
    conn0_flush_err: Option<NetError>,
    conn0_err: &mut Option<NetError>,
) -> Vec<NetError> {
    let mut errs: Vec<NetError> = worker_errors.lock().drain(..).collect();
    if let Some(e) = conn0_flush_err {
        errs.push(e);
    }
    if let Some(e) = conn0_err.take_if(|e| is_http_fatal_or_policy_error(e)) {
        errs.push(e);
    }
    errs
}

fn resolve_stream_first_fatal_or_stop(
    errs: &mut Vec<NetError>,
    cancel_requested: bool,
    pause_requested: bool,
) -> Option<NetError> {
    if !cancel_requested
        && let Some(fatal) = take_highest_priority_http_error(errs)
    {
        return Some(fatal);
    }
    if cancel_requested {
        return Some(NetError::Cancelled);
    }
    if pause_requested {
        return Some(NetError::Paused);
    }
    None
}

const MAX_CAPPED_RANGE_SLICES: u32 = 4096;

fn resolve_stream_first_total_bytes(
    status: u16,
    content_length: u64,
    content_range: Option<&str>,
) -> NetResult<u64> {
    if status == 206 {
        let cr = content_range.unwrap_or("");
        let Some((cr_start, _, cr_tot_opt)) = parse_content_range(cr) else {
            return Err(NetError::Other(
                "Missing or malformed Content-Range header on HTTP 206 response".into(),
            ));
        };
        if cr_start != 0 {
            return Err(NetError::Other(format!(
                "Invalid HTTP 206 Content-Range start {cr_start} for Stream-First transfer"
            )));
        }
        Ok(cr_tot_opt.filter(|&t| t > 0).unwrap_or(content_length))
    } else {
        Ok(content_length)
    }
}

fn compute_single_stream_range_len(
    cr_start: u64,
    cr_end_opt: Option<u64>,
) -> NetResult<Option<u64>> {
    if let Some(cr_end) = cr_end_opt
        && let Some(diff) = cr_end.checked_sub(cr_start)
    {
        let len = diff.checked_add(1).ok_or_else(|| {
            NetError::Other("Invalid Content-Range/Content-Length overflow".into())
        })?;
        return Ok(Some(len));
    }
    Ok(None)
}

fn compute_single_stream_expected_total(
    append_mode: bool,
    written_start: u64,
    stream_len: u64,
    cr_total_opt: Option<u64>,
    cr_range_len: Option<u64>,
) -> NetResult<u64> {
    if append_mode && stream_len > 0 {
        let sum = written_start.checked_add(stream_len).ok_or_else(|| {
            NetError::Other("Invalid Content-Range/Content-Length overflow".into())
        })?;
        Ok(cr_total_opt
            .filter(|&t| t > 0)
            .map_or(sum, |cr_tot| cr_tot.max(sum)))
    } else if let Some(cr_tot) = cr_total_opt.filter(|&t| t > 0) {
        Ok(cr_tot)
    } else if append_mode {
        match cr_range_len {
            Some(rl) => written_start.checked_add(rl).ok_or_else(|| {
                NetError::Other("Invalid Content-Range/Content-Length overflow".into())
            }),
            None => Ok(0),
        }
    } else if stream_len > 0 {
        Ok(stream_len)
    } else {
        Ok(cr_range_len.unwrap_or(0))
    }
}

async fn run_single_stream_http(
    opts: &HttpDownloadOptions,
    state: &Arc<Mutex<SharedTransferState>>,
    mut url: String,
    mut extra_headers: HashMap<String, String>,
    mut part_path: PathBuf,
    mut supports_range: bool,
) -> NetResult<()> {
    let has_verdict = opts.on_preintercept.is_some();
    let conn_timeout = if has_verdict {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(10)
    };
    let use_chrome =
        opts.prefer_chrome_tls || is_chrome_tls_host(&url) || is_chrome_tls_host(&opts.orig_url);
    let mut client = make_client_for_url(&url, &opts.route, conn_timeout, use_chrome, 4)?;
    let should_stop = || {
        opts.pause_token.load(Ordering::Relaxed) || opts.cancel_token.load(Ordering::Relaxed)
    };

    let mut attempt = 0u32;
    let mut capped_range_slices = 0u32;
    let mut burst_429 = 0u32;
    let mut url_refreshed = false;
    let mut force_no_range = false;
    let mut caller_no_range = !supports_range && win_long_fs_path(&part_path).exists();
    let mut range_resets = 0u32;
    let mut cd_applied = false;

    loop {
        if opts.cancel_token.load(Ordering::Relaxed) {
            return Err(NetError::Cancelled);
        }
        if opts.pause_token.load(Ordering::Relaxed) {
            return Err(NetError::Paused);
        }

        let (known_total, if_range_val, has_chunks_meta) = {
            let st = state.lock();
            if st.supports_range && !caller_no_range {
                supports_range = true;
            }
            let ir = if !st.etag.is_empty() {
                st.etag.clone()
            } else {
                st.last_modified.clone()
            };
            (st.total_bytes, ir, !st.chunks.is_empty())
        };

        let mut existing = if force_no_range || caller_no_range || !supports_range || has_chunks_meta
        {
            0
        } else {
            fs::metadata(win_long_fs_path(&part_path))
                .map(|m| m.len())
                .unwrap_or(0)
        };
        if known_total > 0 && existing == known_total && !has_chunks_meta {
            fire_verdict(state, &opts.on_preintercept, true, "ok");
            return Ok(());
        }
        if known_total > 0 && existing > known_total {
            existing = 0;
        }

        let mut req_hdrs = build_request_headers(&url, &extra_headers);
        if existing > 0 {
            req_hdrs.insert("Range".into(), format!("bytes={existing}-"));
            if !if_range_val.is_empty() {
                req_hdrs.insert("If-Range".into(), if_range_val);
            }
        }
        let proxy_url = if is_loopback_url(&url) {
            None
        } else {
            opts.route.proxy_url.clone()
        };

        let rr = match send_with_redirects_guarded(
            &client,
            Method::GET,
            &url,
            &req_hdrs,
            true,
            proxy_url.as_deref(),
            Some(ManagedCookieJar::new()),
            opts.redirect_hop_guard.as_deref(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                if opts.cancel_token.load(Ordering::Relaxed) {
                    return Err(NetError::Cancelled);
                }
                if opts.pause_token.load(Ordering::Relaxed)
                    && !e.is_permanent()
                    && !e.is_proxy_transport()
                {
                    return Err(NetError::Paused);
                }
                if e.is_permanent() || e.is_proxy_transport() || has_verdict {
                    return Err(e);
                }
                attempt += 1;
                if attempt > MAX_CHUNK_RETRIES {
                    return Err(e);
                }
                sleep_interruptible(Duration::from_secs(attempt as u64), should_stop).await;
                continue;
            }
        };
        if opts.cancel_token.load(Ordering::Relaxed) {
            return Err(NetError::Cancelled);
        }
        if opts.pause_token.load(Ordering::Relaxed) {
            return Err(NetError::Paused);
        }

        let status = rr.response.status().as_u16();
        let hdrs = rr.response.headers();

        // HTTP 416 Range Not Satisfiable
        if status == 416 && existing > 0 {
            let tot416 = hdrs
                .get(http::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_total)
                .unwrap_or(known_total);
            if tot416 > 0 && existing == tot416 {
                fire_verdict(state, &opts.on_preintercept, true, "ok");
                return Ok(());
            }
            if tot416 > 0 && existing > tot416 {
                range_resets += 1;
                if range_resets > 3 {
                    return Err(NetError::Other(
                        "Server repeatedly rejected resume range (HTTP 416)".into(),
                    ));
                }
                if safe_unlink(&part_path).is_err() {
                    force_no_range = true;
                }
                let mut st = state.lock();
                st.downloaded_bytes = 0;
                st.total_bytes = tot416;
                st.etag.clear();
                st.last_modified.clear();
                continue;
            }
        }

        if status == 509 {
            let mtl = hdrs.get("x-mega-time-left").and_then(|v| v.to_str().ok());
            let ra = hdrs.get(http::header::RETRY_AFTER).and_then(|v| v.to_str().ok());
            let (wait_s, exact) = parse_retry_after_header(mtl, ra);
            return Err(NetError::QuotaCooldown {
                wait_seconds: wait_s,
                exact,
                reason: "Host quota / rate limit reached (HTTP 509)".into(),
            });
        }
        if status == 429 {
            if has_verdict {
                return Err(NetError::permanent_http(
                    429,
                    "HTTP 429 slot busy during pre-intercept",
                ));
            }
            let mtl = hdrs.get("x-mega-time-left").and_then(|v| v.to_str().ok());
            let ra = hdrs.get(http::header::RETRY_AFTER).and_then(|v| v.to_str().ok());
            let (wait_s, exact) = parse_retry_after_header(mtl, ra);
            if exact && wait_s < 60.0 && burst_429 < 2 {
                burst_429 += 1;
                sleep_interruptible(Duration::from_secs_f64(wait_s), should_stop).await;
                continue;
            }
            return Err(NetError::QuotaCooldown {
                wait_seconds: if exact { wait_s } else { 300.0 },
                exact,
                reason: "Host rate limit reached (HTTP 429)".into(),
            });
        }

        if matches!(status, 403 | 410) && !url_refreshed && !has_verdict
            && let Some(ref refresh_cb) = opts.on_refresh_url
                && let Some((nu, nh)) = refresh_cb().await {
                    validate_refreshed_http_url(&opts.orig_url, &url, &nu)?;
                    if let Some(ref guard) = opts.redirect_hop_guard {
                        guard(&nu).map_err(NetError::ProxyRequired)?;
                    }
                    let prev_url = std::mem::replace(&mut url, nu);
                    if is_loopback_url(&prev_url) != is_loopback_url(&url) {
                        let use_chrome_next = opts.prefer_chrome_tls
                            || is_chrome_tls_host(&url)
                            || is_chrome_tls_host(&opts.orig_url);
                        client = make_client_for_url(
                            &url,
                            &opts.route,
                            conn_timeout,
                            use_chrome_next,
                            4,
                        )?;
                    }
                    extra_headers = nh;
                    url_refreshed = true;
                    continue;
                }

        if existing > 0
            && req_hdrs.contains_key("Range")
            && !force_no_range
            && !should_stop()
            && (matches!(status, 403 | 416) || (status == 503 && attempt >= 2))
        {
            force_no_range = true;
            continue;
        }

        if status == 407 && proxy_url.is_some() {
            return Err(NetError::ProxyTransport(
                "HTTP 407 Proxy Authentication Required".into(),
            ));
        }
        if matches!(status, 400 | 401 | 403 | 404 | 410 | 451) {
            return Err(NetError::permanent_http(
                status,
                format!("HTTP {status} while downloading"),
            ));
        }
        if status >= 400 {
            if status == 503 && has_verdict {
                return Err(NetError::permanent_http(
                    503,
                    "HTTP 503 slot busy during pre-intercept",
                ));
            }
            attempt += 1;
            if attempt > MAX_CHUNK_RETRIES {
                return Err(NetError::Other(format!("HTTP {status} while downloading")));
            }
            sleep_interruptible(Duration::from_secs(attempt as u64), should_stop).await;
            continue;
        }
        if status != 200 && status != 206 {
            return Err(NetError::Other(format!(
                "Unexpected HTTP {status} while downloading"
            )));
        }

        let raw_cdisp = hdrs
            .get(http::header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if opts.expect_file {
            let ctype = hdrs
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ctype.contains("text/html") && !raw_cdisp.to_ascii_lowercase().contains("attachment")
            {
                let (snippet, challenge) = read_html_snippet(rr.response, 4096).await;
                return Err(NetError::HtmlResponse {
                    status,
                    challenge_detected: challenge,
                    snippet,
                });
            }
        }

        let mut append_mode = false;
        let mut cr_total_opt: Option<u64> = None;
        let mut cr_range_len: Option<u64> = None;
        if status == 206 {
            let cr = hdrs
                .get(http::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if let Some((cr_start, cr_end_opt, tot_opt)) = parse_content_range(cr) {
                if existing == 0 && cr_start != 0 {
                    return Err(NetError::Other(format!(
                        "Invalid HTTP 206 Content-Range start {cr_start} for fresh transfer"
                    )));
                }
                cr_total_opt = tot_opt;
                cr_range_len = compute_single_stream_range_len(cr_start, cr_end_opt)?;
                if existing > 0 {
                    if let Some(cr_tot) = tot_opt {
                        if known_total > 0 && cr_tot != known_total {
                            // Mismatched total below -> reset
                        } else if cr_start == existing {
                            append_mode = true;
                        }
                    } else if cr_start == existing {
                        append_mode = true;
                    }
                }
            } else if existing == 0 {
                return Err(NetError::Other(
                    "Missing or malformed Content-Range header on HTTP 206 response".into(),
                ));
            }
            if existing > 0 && !append_mode {
                let cr_mismatch_total = cr_total_opt.unwrap_or(0);
                range_resets += 1;
                if range_resets > 3 {
                    return Err(NetError::Other(
                        "Server repeatedly returned mismatched Content-Range (HTTP 206)".into(),
                    ));
                }
                if safe_unlink(&part_path).is_err() {
                    force_no_range = true;
                }
                let mut st = state.lock();
                st.downloaded_bytes = 0;
                st.total_bytes = cr_mismatch_total;
                st.etag.clear();
                st.last_modified.clear();
                continue;
            }
        }

        let written_start = if append_mode { existing } else { 0 };
        let stream_len = hdrs
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let expected_total = compute_single_stream_expected_total(
            append_mode,
            written_start,
            stream_len,
            cr_total_opt,
            cr_range_len,
        )?;

        fire_verdict(state, &opts.on_preintercept, true, "ok");

        // Unlink stale .aetherpart BEFORE updating validators, renaming, or checking disk space!
        let had_stale = !append_mode && win_long_fs_path(&part_path).exists();
        if had_stale {
            safe_unlink(&part_path)
                .map_err(|e| NetError::Other(format!("Failed to unlink stale part: {e}")))?;
        }
        if !append_mode && !win_long_fs_path(&part_path).exists() {
            caller_no_range = false;
            force_no_range = false;
        }

        let resp_etag = hdrs
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_strong_etag)
            .unwrap_or_default();
        let resp_lm = hdrs
            .get(http::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let ar_ok = hdrs
            .get(http::header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_ascii_lowercase().contains("bytes"))
            .unwrap_or(false)
            || status == 206;

        {
            let mut st = state.lock();
            st.final_url = rr.final_url.clone();
            if ar_ok {
                st.supports_range = true;
                supports_range = true;
            }
            if !append_mode && (existing > 0 || had_stale) {
                st.downloaded_bytes = 0;
                st.total_bytes = expected_total;
                st.etag = resp_etag;
                st.last_modified = resp_lm;
            } else {
                if expected_total > 0 && st.total_bytes == 0 {
                    st.total_bytes = expected_total;
                }
                if !resp_etag.is_empty() {
                    st.etag = resp_etag;
                }
                if !resp_lm.is_empty() {
                    st.last_modified = resp_lm;
                }
            }
        }

        // Dynamic Content-Disposition rename at byte 0
        if !append_mode && !raw_cdisp.is_empty() && !cd_applied
            && let Some(cd_name) = parse_content_disposition(&raw_cdisp) {
                cd_applied = true;
                let mut st = state.lock();
                if st.filename != cd_name {
                    let uniq = unique_target_filename(&opts.save_dir, &cd_name);
                    let new_part = aether_core::fs_io::part_path(&opts.save_dir.join(&uniq));
                    st.filename = uniq;
                    st.part_path = new_part.clone();
                    part_path = new_part;
                }
            }

        if expected_total > 0 {
            ensure_disk_space(
                &opts.save_dir,
                expected_total,
                if append_mode { Some(&part_path) } else { None },
            )
            .map_err(NetError::InsufficientDiskSpace)?;
        }

        let mut open_opts = OpenOptions::new();
        open_opts.create(true).write(true);
        if append_mode {
            open_opts.append(true);
        } else {
            open_opts.truncate(true);
        }
        let mut fp = open_opts
            .open(win_long_fs_path(&part_path))
            .map_err(|e| NetError::Other(format!("Failed to open part file: {e}")))?;
        if !append_mode && expected_total > 0 {
            let _ = fast_preallocate(&fp, expected_total, true);
        }

        let mut written = written_start;
        let mut meter = SpeedMeter::new();
        let mut wbuf = Vec::with_capacity(256 * 1024);
        let mut head_buf = Vec::new();
        let mut enc_checked = written_start > 0;
        let mut last_flush = Instant::now();
        let mut last_ui = Instant::now();
        let mut stream = rr.response.bytes_stream();
        let mut stream_err: Option<NetError> = None;

        while !should_stop() {
            let Some(item) = stream.next().await else {
                break;
            };
            if should_stop() {
                break;
            }
            let chunk = match item {
                Ok(b) => b,
                Err(e) => {
                    stream_err = Some(map_wreq_error(e, proxy_url.as_deref()));
                    break;
                }
            };
            if chunk.is_empty() {
                continue;
            }
            opts.limiter
                .consume_async(chunk.len() as u64, should_stop)
                .await;
            if should_stop() {
                break;
            }
            wbuf.extend_from_slice(&chunk);
            let thresh = opts.limiter.effective_flush_bytes(written + wbuf.len() as u64);
            if wbuf.len() >= thresh || last_flush.elapsed() >= Duration::from_millis(100) {
                if !enc_checked {
                    let need = 8192usize.saturating_sub(head_buf.len());
                    head_buf.extend_from_slice(&wbuf[..wbuf.len().min(need)]);
                }
                if let Err(io_e) = fp.write_all(&wbuf) {
                    if is_enospc(&io_e) {
                        return Err(NetError::InsufficientDiskSpace(
                            "Disk became full while writing download".into(),
                        ));
                    }
                    return Err(NetError::Other(format!("Disk write failed: {io_e}")));
                }
                let n = wbuf.len() as u64;
                written += n;
                wbuf.clear();
                last_flush = Instant::now();
                meter.record(n);

                if !enc_checked && head_buf.len() >= 64 {
                    let det = check_archive_encryption_and_notify(
                        state,
                        &opts.on_encryption_detected,
                        &head_buf,
                        &[],
                        expected_total,
                    );
                    if det.is_some() || head_buf.len() >= 8192 {
                        enc_checked = true;
                    }
                }
                if last_ui.elapsed() >= Duration::from_millis(100) {
                    last_ui = Instant::now();
                    let bps = meter.sample();
                    let eta = if expected_total > written && bps > 1.0 {
                        ((expected_total - written) as f64 / bps) as u64
                    } else {
                        0
                    };
                    if let Some(ref cb) = opts.on_progress {
                        cb(ProgressUpdate {
                            downloaded_bytes: written,
                            total_bytes: expected_total,
                            speed_bps: bps,
                            eta_seconds: eta,
                            chunks: Vec::new(),
                        });
                    }
                }
            }
        }

        if !wbuf.is_empty() {
            if !enc_checked {
                let need = 8192usize.saturating_sub(head_buf.len());
                head_buf.extend_from_slice(&wbuf[..wbuf.len().min(need)]);
            }
            if let Err(io_e) = fp.write_all(&wbuf) {
                if is_enospc(&io_e) {
                    return Err(NetError::InsufficientDiskSpace(
                        "Disk became full while writing download".into(),
                    ));
                }
                return Err(NetError::Other(format!("Disk write failed: {io_e}")));
            }
            let n = wbuf.len() as u64;
            written += n;
            wbuf.clear();
            meter.record(n);
            if !enc_checked && head_buf.len() >= 64 {
                let _ = check_archive_encryption_and_notify(
                    state,
                    &opts.on_encryption_detected,
                    &head_buf,
                    &[],
                    expected_total,
                );
            }
        }
        let _ = fp.flush();
        drop(fp);

        // Final tail encryption check once transfer finishes
        if !should_stop() && written >= 64
            && let Ok(rf) = File::open(win_long_fs_path(&part_path)) {
                let hlen = written.min(8192) as usize;
                let tlen = written.min(65536) as usize;
                let mut hs = vec![0u8; hlen];
                let mut ts = vec![0u8; tlen];
                if let (Ok(hn), Ok(tn)) = (
                    pread_at(&rf, 0, &mut hs),
                    pread_at(&rf, written.saturating_sub(tlen as u64), &mut ts),
                ) {
                    let _ = check_archive_encryption_and_notify(
                        state,
                        &opts.on_encryption_detected,
                        &hs[..hn],
                        &ts[..tn],
                        written,
                    );
                }
            }

        {
            let mut st = state.lock();
            st.downloaded_bytes = written;
            if expected_total > 0 {
                st.total_bytes = expected_total;
            }
        }

        if let Some(e) = stream_err {
            if opts.cancel_token.load(Ordering::Relaxed) {
                return Err(NetError::Cancelled);
            }
            if opts.pause_token.load(Ordering::Relaxed)
                && !e.is_permanent()
                && !e.is_proxy_transport()
            {
                return Err(NetError::Paused);
            }
            if e.is_permanent() || e.is_proxy_transport() {
                return Err(e);
            }
            attempt += 1;
            if attempt > MAX_CHUNK_RETRIES {
                return Err(e);
            }
            sleep_interruptible(Duration::from_secs(attempt as u64), should_stop).await;
            continue;
        }
        if should_stop() {
            return Ok(());
        }
        if expected_total > 0 && written < expected_total {
            if status == 206 && written > written_start {
                capped_range_slices += 1;
                if capped_range_slices > MAX_CAPPED_RANGE_SLICES {
                    return Err(NetError::Other(format!(
                        "Exceeded maximum capped HTTP 206 range slices ({MAX_CAPPED_RANGE_SLICES}) at {written} / {expected_total} bytes"
                    )));
                }
                attempt = 0;
                continue;
            }
            attempt += 1;
            if attempt > MAX_CHUNK_RETRIES {
                return Err(NetError::Other(format!(
                    "Incomplete HTTP stream ({written} / {expected_total} bytes)"
                )));
            }
            sleep_interruptible(Duration::from_secs(attempt as u64), should_stop).await;
            continue;
        }
        return Ok(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::fs_io::compute_file_sha256;
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    /// Spawn a configurable local HTTP/1.1 test server supporting 206 Range, If-Range,
    /// Content-Disposition, HTML gate, and request counting.
    struct MockServerCfg {
        payload: Arc<Vec<u8>>,
        etag: String,
        support_range: bool,
        content_disposition: Option<String>,
        html_gate: bool,
        delay_chunk0_ms: u64,
    }

    async fn spawn_mock_http(cfg: MockServerCfg) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let total_reqs = Arc::new(AtomicUsize::new(0));
        let range_reqs = Arc::new(AtomicUsize::new(0));
        let total_c = total_reqs.clone();
        let range_c = range_reqs.clone();
        let cfg = Arc::new(cfg);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let cfg = cfg.clone();
                let total_c = total_c.clone();
                let range_c = range_c.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let method = req_line.split_whitespace().next().unwrap_or("GET").to_string();
                    let mut headers = HashMap::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    drop(reader);
                    total_c.fetch_add(1, Ordering::SeqCst);

                    if cfg.html_gate {
                        let body = b"<html><title>Just a moment...</title><body>Please verify that you are human</body></html>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                        return;
                    }

                    let total = cfg.payload.len();
                    let cd_hdr = cfg
                        .content_disposition
                        .as_ref()
                        .map(|c| format!("Content-Disposition: {c}\r\n"))
                        .unwrap_or_default();
                    let etag_hdr = if cfg.etag.is_empty() {
                        String::new()
                    } else {
                        format!("ETag: {}\r\n", cfg.etag)
                    };
                    let ar_hdr = if cfg.support_range {
                        "Accept-Ranges: bytes\r\n"
                    } else {
                        "Accept-Ranges: none\r\n"
                    };

                    // Check If-Range
                    let if_range_mismatch = headers
                        .get("if-range")
                        .map(|ir| !cfg.etag.is_empty() && ir.trim() != cfg.etag.trim())
                        .unwrap_or(false);

                    if cfg.support_range && !if_range_mismatch
                        && let Some(range_val) = headers.get("range") {
                            range_c.fetch_add(1, Ordering::SeqCst);
                            if let Some(spec) = range_val.strip_prefix("bytes=") {
                                let (s_str, e_str) = spec.split_once('-').unwrap_or((spec, ""));
                                let start: usize = s_str.parse().unwrap_or(0);
                                let end: usize = if e_str.is_empty() {
                                    total.saturating_sub(1)
                                } else {
                                    e_str.parse::<usize>().unwrap_or(total.saturating_sub(1)).min(total.saturating_sub(1))
                                };
                                if start >= total {
                                    let resp = format!(
                                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    );
                                    let _ = sock.write_all(resp.as_bytes()).await;
                                    return;
                                }
                                let slice = &cfg.payload[start..=end];
                                let resp = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n{ar_hdr}{etag_hdr}{cd_hdr}Content-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    slice.len()
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                                if method != "HEAD" {
                                    if start == 0 && cfg.delay_chunk0_ms > 0 {
                                        // Drip chunk 0 slowly so fast peers trigger straggler bisection!
                                        for part in slice.chunks(64 * 1024) {
                                            if sock.write_all(part).await.is_err() {
                                                break;
                                            }
                                            tokio::time::sleep(Duration::from_millis(cfg.delay_chunk0_ms)).await;
                                        }
                                    } else {
                                        let _ = sock.write_all(slice).await;
                                    }
                                }
                                return;
                            }
                        }

                    // Full 200 OK
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n{ar_hdr}{etag_hdr}{cd_hdr}Content-Length: {total}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    if method != "HEAD" {
                        if cfg.delay_chunk0_ms > 0 {
                            for part in cfg.payload.chunks(64 * 1024) {
                                if sock.write_all(part).await.is_err() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(cfg.delay_chunk0_ms)).await;
                            }
                        } else {
                            let _ = sock.write_all(&cfg.payload).await;
                        }
                    }
                });
            }
        });

        (format!("http://127.0.0.1:{port}/file.bin"), total_reqs, range_reqs)
    }

    fn make_payload(size: usize) -> (Vec<u8>, String) {
        let data: Vec<u8> = (0..size).map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xFF) as u8).collect();
        let hash = hex::encode(Sha256::digest(&data));
        (data, hash)
    }

    #[tokio::test]
    async fn mode_a_multi_chunk_206_and_tail_bisection_byte_exact_sha256() {
        let (payload, expected_sha) = make_payload(3 * 1024 * 1024 + 137);
        let (url, _, range_reqs) = spawn_mock_http(MockServerCfg {
            payload: Arc::new(payload),
            etag: r#""v1""#.into(),
            support_range: true,
            content_disposition: None,
            html_gate: false,
            delay_chunk0_ms: 8, // slow chunk 0 triggers straggler bisection!
        })
        .await;

        let dir = tempdir().unwrap();
        let mut opts = HttpDownloadOptions::simple(url, dir.path().to_path_buf(), "multi.bin");
        opts.total_bytes = (3 * 1024 * 1024 + 137) as u64;
        opts.supports_range = true;
        opts.desired_chunks = 4;
        opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));

        let out = download_http(opts).await.unwrap();
        assert!(out.used_multi_chunk);
        assert!(range_reqs.load(Ordering::SeqCst) >= 4);
        assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
    }

    #[tokio::test]
    async fn mode_b_stream_first_splits_mid_stream_with_byte_exact_sha256() {
        let (payload, expected_sha) = make_payload(2 * 1024 * 1024 + 513);
        let (url, total_reqs, range_reqs) = spawn_mock_http(MockServerCfg {
            payload: Arc::new(payload),
            etag: r#""sf1""#.into(),
            support_range: true,
            content_disposition: Some("attachment; filename=\"renamed_sf.bin\"".into()),
            html_gate: false,
            delay_chunk0_ms: 4,
        })
        .await;

        let dir = tempdir().unwrap();
        let verdict_ok = Arc::new(AtomicBool::new(false));
        let v_clone = verdict_ok.clone();
        let mut opts = HttpDownloadOptions::simple(url, dir.path().to_path_buf(), "initial.bin");
        opts.total_bytes = 0; // Triggers Mode B Stream-First!
        opts.supports_range = false;
        opts.desired_chunks = 4;
        opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
        opts.on_preintercept = Some(Arc::new(move |ok, _| {
            v_clone.store(ok, Ordering::SeqCst);
        }));

        let out = download_http(opts).await.unwrap();
        assert!(verdict_ok.load(Ordering::SeqCst), "pre-intercept verdict must fire true");
        assert!(out.used_stream_first_split, "Stream-First should have split mid-stream");
        assert_eq!(out.filename, "renamed_sf.bin");
        assert!(range_reqs.load(Ordering::SeqCst) >= 1);
        assert!(total_reqs.load(Ordering::SeqCst) >= 2);
        assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
    }

    #[tokio::test]
    async fn if_range_200_mismatch_triggers_clean_restart_without_corruption() {
        let (payload, expected_sha) = make_payload(2 * 1024 * 1024);
        let (url, _, _) = spawn_mock_http(MockServerCfg {
            payload: Arc::new(payload),
            etag: r#""v2-new""#.into(),
            support_range: true,
            content_disposition: None,
            html_gate: false,
            delay_chunk0_ms: 0,
        })
        .await;

        let dir = tempdir().unwrap();
        let stale_part = dir.path().join("changed.bin.aetherpart");
        // Write stale garbage of the same size with mismatched old ETag
        fs::write(&stale_part, vec![0xAAu8; 2 * 1024 * 1024]).unwrap();

        let mut opts = HttpDownloadOptions::simple(url, dir.path().to_path_buf(), "changed.bin");
        opts.total_bytes = 2 * 1024 * 1024;
        opts.supports_range = true;
        opts.desired_chunks = 2;
        opts.etag = r#""v1-old""#.into();
        opts.saved_chunks = vec![
            ChunkState {
                id: 0,
                start: 0,
                end: 1024 * 1024 - 1,
                current: 512 * 1024,
            },
            ChunkState {
                id: 1,
                start: 1024 * 1024,
                end: 2 * 1024 * 1024 - 1,
                current: 1024 * 1024,
            },
        ];
        opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));

        let out = download_http(opts).await.unwrap();
        assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
    }

    #[tokio::test]
    async fn html_gate_triggers_html_response_error_and_negative_verdict() {
        let (url, _, _) = spawn_mock_http(MockServerCfg {
            payload: Arc::new(Vec::new()),
            etag: String::new(),
            support_range: false,
            content_disposition: None,
            html_gate: true,
            delay_chunk0_ms: 0,
        })
        .await;

        let dir = tempdir().unwrap();
        let verdict = Arc::new(Mutex::new(None::<bool>));
        let v_clone = verdict.clone();
        let mut opts = HttpDownloadOptions::simple(url, dir.path().to_path_buf(), "archive.zip");
        opts.desired_chunks = 1;
        opts.expect_file = true;
        opts.on_preintercept = Some(Arc::new(move |ok, _| {
            *v_clone.lock() = Some(ok);
        }));

        let err = download_http(opts).await.unwrap_err();
        match err {
            NetError::HtmlResponse {
                status,
                challenge_detected,
                ..
            } => {
                assert_eq!(status, 200);
                assert!(challenge_detected.is_some());
            }
            other => panic!("expected HtmlResponse, got: {other:?}"),
        }
        assert_eq!(*verdict.lock(), Some(false));
    }

    #[test]
    fn host_cap_table_ttl_and_aimd_relaxation() {
        let caps = RuntimeHostCapTable::new();
        caps.record_cap(&["example.com"], 2, 900.0);
        assert_eq!(caps.get_cap(&["example.com"]), Some(2));
        // Clean completion with zero grace bumps cap + 2
        caps.record_clean_with_grace(&["example.com"], Duration::ZERO);
        assert_eq!(caps.get_cap(&["example.com"]), Some(4));
    }

    #[tokio::test]
    async fn mode_b_error_fires_negative_verdict_and_cleans_zero_byte_part() {
        let (url, _, _) = spawn_mock_http(MockServerCfg {
            payload: Arc::new(Vec::new()),
            etag: String::new(),
            support_range: false,
            content_disposition: None,
            html_gate: true,
            delay_chunk0_ms: 0,
        })
        .await;

        let dir = tempdir().unwrap();
        let verdict = Arc::new(Mutex::new(None::<bool>));
        let v_cb = verdict.clone();
        let mut opts = HttpDownloadOptions::simple(url, dir.path().to_path_buf(), "sf_fail.bin");
        opts.total_bytes = 0; // Forces Mode B Stream-First!
        opts.desired_chunks = 4;
        opts.expect_file = true;
        opts.on_preintercept = Some(Arc::new(move |ok, _| {
            *v_cb.lock() = Some(ok);
        }));

        let err = download_http(opts).await.unwrap_err();
        assert!(matches!(err, NetError::HtmlResponse { .. }));
        assert_eq!(
            *verdict.lock(),
            Some(false),
            "Mode B failure must fire negative pre-intercept verdict"
        );
        assert!(!dir.path().join("sf_fail.bin.aetherpart").exists());
    }

    #[tokio::test]
    async fn mode_c_already_complete_fires_positive_verdict() {
        let dir = tempdir().unwrap();
        let part = dir.path().join("done.bin.aetherpart");
        fs::write(&part, b"12345678").unwrap();

        let verdict = Arc::new(Mutex::new(None::<bool>));
        let v_cb = verdict.clone();
        let mut opts = HttpDownloadOptions::simple(
            "http://127.0.0.1:9/done.bin",
            dir.path().to_path_buf(),
            "done.bin",
        );
        opts.total_bytes = 8;
        opts.supports_range = true;
        opts.desired_chunks = 1;
        opts.on_preintercept = Some(Arc::new(move |ok, _| {
            *v_cb.lock() = Some(ok);
        }));

        let out = download_http(opts).await.unwrap();
        assert_eq!(*verdict.lock(), Some(true));
        assert_eq!(fs::read(&out.final_path).unwrap(), b"12345678");
    }

    #[tokio::test]
    async fn mode_a_416_triggers_clean_restart_and_completes() {
        let (payload, expected_sha) = make_payload(1_200_000);
        let payload_arc = Arc::new(payload);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let p_srv = payload_arc.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let p = p_srv.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut hdrs = HashMap::new();
                    loop {
                        let mut line = String::new();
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

                    let total = p.len();
                    if let Some(rv) = hdrs.get("range")
                        && let Some(spec) = rv.strip_prefix("bytes=")
                    {
                        let (s_s, e_s) = spec.split_once('-').unwrap_or((spec, ""));
                        let start: usize = s_s.parse().unwrap_or(0);
                        let end: usize = if e_s.is_empty() {
                            total - 1
                        } else {
                            e_s.parse().unwrap_or(total - 1)
                        };
                        if start >= total || end >= total {
                            let resp = format!(
                                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            return;
                        }
                        let slice = &p[start..=end];
                        let resp = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            slice.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                        return;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&p).await;
                });
            }
        });

        let dir = tempdir().unwrap();
        let caps = Arc::new(RuntimeHostCapTable::new());
        // Pretend remote file was previously 2_000_000 bytes (larger than actual 1_200_000) -> upper chunk hits 416!
        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/shrunk.bin"),
            dir.path().to_path_buf(),
            "shrunk.bin",
        );
        opts.total_bytes = 2_000_000;
        opts.supports_range = true;
        opts.desired_chunks = 2;
        opts.host_caps = Some(caps.clone());

        let out = download_http(opts).await.unwrap();
        assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
        assert_eq!(caps.get_cap(&["127.0.0.1"]), None, "416 must not lower host cap");
    }

    #[tokio::test]
    async fn mode_c_chunked_206_uses_content_range_total_fallback() {
        let payload = b"0123456789ABCDEFGHIJ".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let p_srv = Arc::new(payload.clone());

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut reader = BufReader::new(&mut sock);
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                drop(reader);
                // Chunked 206 with NO Content-Length header!
                let body = &p_srv[10..];
                let resp = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-19/20\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    body.len(),
                    std::str::from_utf8(body).unwrap()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let dir = tempdir().unwrap();
        fs::write(dir.path().join("chunked206.bin.aetherpart"), &payload[..10]).unwrap();
        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/chunked206.bin"),
            dir.path().to_path_buf(),
            "chunked206.bin",
        );
        opts.supports_range = true;
        opts.desired_chunks = 1;

        let out = download_http(opts).await.unwrap();
        assert_eq!(out.total_bytes, 20);
        assert_eq!(fs::read(&out.final_path).unwrap(), payload);
    }

    #[tokio::test]
    async fn mode_c_content_range_and_content_length_overflow_returns_err_without_panic() {
        // Direct unit verification of all 3 checked_add overflow sites
        assert!(compute_single_stream_range_len(0, Some(u64::MAX))
            .unwrap_err()
            .to_string()
            .contains("Invalid Content-Range/Content-Length overflow"));
        assert!(
            compute_single_stream_expected_total(true, 10, u64::MAX - 5, None, None)
                .unwrap_err()
                .to_string()
                .contains("Invalid Content-Range/Content-Length overflow")
        );
        assert!(
            compute_single_stream_expected_total(true, 10, 0, None, Some(u64::MAX - 5))
                .unwrap_err()
                .to_string()
                .contains("Invalid Content-Range/Content-Length overflow")
        );

        // Live end-to-end Mode C tests over local mock HTTP server
        for (idx, resp_headers) in [
            // Case 0: cr_end - cr_start + 1 overflows u64::MAX
            format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{}/*\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
                u64::MAX
            ),
            // Case 1: written_start (10) + Content-Length (u64::MAX - 5) overflows
            format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-19/20\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                u64::MAX - 5
            ),
            // Case 2: written_start (10) + cr_range_len (u64::MAX - 9) overflows
            format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-{}/*\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
                u64::MAX
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut reader = BufReader::new(&mut sock);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    drop(reader);
                    let _ = sock.write_all(resp_headers.as_bytes()).await;
                    // Keep socket open briefly so client finishes reading headers before EOF
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            });

            let dir = tempdir().unwrap();
            if idx > 0 {
                fs::write(dir.path().join("ovf.bin.aetherpart"), b"0123456789").unwrap();
            }
            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{port}/ovf.bin"),
                dir.path().to_path_buf(),
                "ovf.bin",
            );
            opts.supports_range = true;
            opts.desired_chunks = 1;

            let err = download_http(opts).await.unwrap_err();
            assert!(
                err.to_string().contains("Invalid Content-Range/Content-Length overflow"),
                "case {idx} expected overflow error, got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn mode_a_resume_prebisects_incomplete_chunks_and_spawns_parallel_workers() {
        // 5 MiB file: chunks 1, 2, 3 are ALREADY finished on disk; only chunk 0 (4 MiB) remains!
        // Resuming with desired_chunks = 4 MUST ignore completed chunks, pre-bisect chunk 0 into 4
        // chunks, and spawn 4 concurrent parallel workers!
        let total_size = 5 * 1024 * 1024usize;
        let rem_chunk0 = 4 * 1024 * 1024usize;
        let (payload, expected_sha) = make_payload(total_size);
        let payload_arc = Arc::new(payload.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let active_conns = Arc::new(AtomicUsize::new(0));
        let peak_conns = Arc::new(AtomicUsize::new(0));
        let range_reqs = Arc::new(AtomicUsize::new(0));
        let active_srv = active_conns.clone();
        let peak_srv = peak_conns.clone();
        let range_srv = range_reqs.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let p = payload_arc.clone();
                let active = active_srv.clone();
                let peak = peak_srv.clone();
                let rc = range_srv.clone();
                tokio::spawn(async move {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);

                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) > 0 {
                        let mut hdrs = HashMap::new();
                        loop {
                            let mut line = String::new();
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
                        // Brief delay so concurrent workers overlap measurably
                        tokio::time::sleep(Duration::from_millis(60)).await;

                        if let Some(rv) = hdrs.get("range")
                            && let Some(spec) = rv.strip_prefix("bytes=")
                        {
                            rc.fetch_add(1, Ordering::SeqCst);
                            let (s_s, e_s) = spec.split_once('-').unwrap_or((spec, ""));
                            let start: usize = s_s.parse().unwrap_or(0);
                            let end: usize = e_s.parse().unwrap_or(p.len() - 1).min(p.len() - 1);
                            let slice = &p[start..=end];
                            let resp = format!(
                                "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                p.len(),
                                slice.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(slice).await;
                        }
                    }

                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        let dir = tempdir().unwrap();
        let part_file = dir.path().join("resumed.bin.aetherpart");
        // Pre-populate final 1 MiB (chunks 1, 2, 3) on disk; leave first 4 MiB (chunk 0) zeroed
        let mut disk_init = vec![0u8; total_size];
        disk_init[rem_chunk0..].copy_from_slice(&payload[rem_chunk0..]);
        fs::write(&part_file, &disk_init).unwrap();

        let step_done = (total_size - rem_chunk0) / 3;
        let saved_chunks = vec![
            ChunkState {
                id: 0,
                start: 0,
                end: (rem_chunk0 - 1) as u64,
                current: 0, // Incomplete: 4 MiB remaining!
            },
            ChunkState {
                id: 1,
                start: rem_chunk0 as u64,
                end: (rem_chunk0 + step_done - 1) as u64,
                current: (rem_chunk0 + step_done) as u64, // Complete
            },
            ChunkState {
                id: 2,
                start: (rem_chunk0 + step_done) as u64,
                end: (rem_chunk0 + 2 * step_done - 1) as u64,
                current: (rem_chunk0 + 2 * step_done) as u64, // Complete
            },
            ChunkState {
                id: 3,
                start: (rem_chunk0 + 2 * step_done) as u64,
                end: (total_size - 1) as u64,
                current: total_size as u64, // Complete
            },
        ];

        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/resumed.bin"),
            dir.path().to_path_buf(),
            "resumed.bin",
        );
        opts.total_bytes = total_size as u64;
        opts.supports_range = true;
        opts.desired_chunks = 4;
        opts.saved_chunks = saved_chunks;
        opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));

        let out = download_http(opts).await.unwrap();
        assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
        assert!(
            range_reqs.load(Ordering::SeqCst) >= 4,
            "expected >= 4 pre-bisected Range requests, got {}",
            range_reqs.load(Ordering::SeqCst)
        );
        assert!(
            peak_conns.load(Ordering::SeqCst) >= 3,
            "expected parallel workers spawned up to num_chunks, peak concurrency was {}",
            peak_conns.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn chunks_valid_for_file_rejects_u64_max_end_without_overflow() {
        let max_end_single = vec![ChunkState {
            id: 0,
            start: 0,
            end: u64::MAX,
            current: 0,
        }];
        assert!(!chunks_valid_for_file(&max_end_single, u64::MAX, u64::MAX));
        assert!(!chunks_valid_for_file(&max_end_single, 100, 100));

        // Release-mode wrap-around spoof (`end = u64::MAX` wrapping `expected` back to `0`)
        let wrap_spoof = vec![
            ChunkState {
                id: 0,
                start: 0,
                end: u64::MAX,
                current: 0,
            },
            ChunkState {
                id: 1,
                start: 0,
                end: 99,
                current: 100,
            },
        ];
        assert!(!chunks_valid_for_file(&wrap_spoof, 100, 100));

        // Out-of-bounds `ch.end >= total_bytes`
        let oob = vec![ChunkState {
            id: 0,
            start: 0,
            end: 100,
            current: 50,
        }];
        assert!(!chunks_valid_for_file(&oob, 100, 100));

        // Largest representable valid range (`0..=u64::MAX - 1`, covering `u64::MAX` bytes)
        let max_valid = vec![ChunkState {
            id: 0,
            start: 0,
            end: u64::MAX - 1,
            current: u64::MAX,
        }];
        assert!(chunks_valid_for_file(&max_valid, u64::MAX, u64::MAX));

        // Normal valid multi-chunk layout
        let ok = vec![
            ChunkState {
                id: 0,
                start: 0,
                end: 49,
                current: 50,
            },
            ChunkState {
                id: 1,
                start: 50,
                end: 99,
                current: 75,
            },
        ];
        assert!(chunks_valid_for_file(&ok, 100, 100));
    }

    #[tokio::test]
    async fn mode_c_capped_206_resume_preserves_total_and_completes_without_retry_burnout() {
        // Unit checks on compute_single_stream_expected_total for capped 206 resume
        assert_eq!(
            compute_single_stream_expected_total(true, 100, 100, Some(500), Some(100)).unwrap(),
            500
        );
        assert_eq!(
            compute_single_stream_expected_total(true, 100, 100, None, Some(100)).unwrap(),
            200
        );
        assert_eq!(
            compute_single_stream_expected_total(true, 100, 400, Some(500), Some(400)).unwrap(),
            500
        );

        // End-to-end Mode C resume from byte 100 of 500 where first 206 is capped to 100-199/500
        // and subsequent slices are capped to 50 bytes each (7 slices total > MAX_CHUNK_RETRIES).
        let (payload, expected_sha) = make_payload(500);
        let payload_arc = Arc::new(payload.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_srv = req_count.clone();
        let p_srv = payload_arc.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let p = p_srv.clone();
                let rc = req_srv.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut hdrs = HashMap::new();
                    loop {
                        let mut line = String::new();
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
                    let n = rc.fetch_add(1, Ordering::SeqCst);
                    let total = p.len();
                    let start: usize = hdrs
                        .get("range")
                        .and_then(|r| r.strip_prefix("bytes="))
                        .and_then(|s| s.split_once('-'))
                        .and_then(|(s, _)| s.parse().ok())
                        .unwrap_or(0);
                    let cap = if n == 0 { 100 } else { 50 };
                    let end = (start + cap - 1).min(total - 1);
                    let slice = &p[start..=end];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        slice.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(slice).await;
                });
            }
        });

        let dir = tempdir().unwrap();
        fs::write(dir.path().join("capped.bin.aetherpart"), &payload[..100]).unwrap();
        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/capped.bin"),
            dir.path().to_path_buf(),
            "capped.bin",
        );
        opts.supports_range = true;
        opts.desired_chunks = 1;

        let out = download_http(opts).await.unwrap();
        assert_eq!(out.total_bytes, 500);
        assert_eq!(out.downloaded_bytes, 500);
        assert_eq!(req_count.load(Ordering::SeqCst), 7);
        assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
    }

    #[tokio::test]
    async fn mode_c_fresh_206_rejects_nonzero_start_and_malformed_content_range() {
        for (idx, cr_header) in [
            Some("Content-Range: bytes 100-199/500\r\n"),
            None,
            Some("Content-Range: bytes invalid\r\n"),
        ]
        .into_iter()
        .enumerate()
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut reader = BufReader::new(&mut sock);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    drop(reader);
                    let cr = cr_header.unwrap_or("");
                    let body = vec![0x5Au8; 100];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\n{cr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                }
            });

            let dir = tempdir().unwrap();
            let verdict = Arc::new(Mutex::new(None::<bool>));
            let v_cb = verdict.clone();
            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{port}/bad206_{idx}.bin"),
                dir.path().to_path_buf(),
                format!("bad206_{idx}.bin"),
            );
            opts.desired_chunks = 1;
            opts.on_preintercept = Some(Arc::new(move |ok, _| {
                *v_cb.lock() = Some(ok);
            }));

            let err = download_http(opts).await.unwrap_err();
            assert!(
                matches!(err, NetError::Other(_)),
                "case {idx} must reject invalid fresh 206, got: {err:?}"
            );
            assert_eq!(*verdict.lock(), Some(false));
            assert!(!dir.path().join(format!("bad206_{idx}.bin")).exists());
            assert!(!dir.path().join(format!("bad206_{idx}.bin.aetherpart")).exists());
        }
    }

    #[tokio::test]
    async fn mode_b_206_uses_content_range_total_and_rejects_nonzero_or_missing_content_range() {
        // Direct unit verification of resolve_stream_first_total_bytes
        assert_eq!(
            resolve_stream_first_total_bytes(206, 1000, Some("bytes 0-999/5000")).unwrap(),
            5000
        );
        assert_eq!(
            resolve_stream_first_total_bytes(206, 1000, Some("bytes 0-999/*")).unwrap(),
            1000
        );
        assert_eq!(resolve_stream_first_total_bytes(200, 1000, None).unwrap(), 1000);
        assert!(resolve_stream_first_total_bytes(206, 1000, Some("bytes 100-1099/5000")).is_err());
        assert!(resolve_stream_first_total_bytes(206, 1000, None).is_err());
        assert!(resolve_stream_first_total_bytes(206, 1000, Some("invalid")).is_err());

        // 1. Live Mode B 206 with Content-Length: 1000 + Content-Range: bytes 0-999/5000
        //    must compute total_bytes = 5000 and hand off to Mode C to finish all 5000 bytes!
        let (payload, expected_sha) = make_payload(5000);
        let payload_arc = Arc::new(payload);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let p_srv = payload_arc.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let p = p_srv.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut hdrs = HashMap::new();
                    loop {
                        let mut line = String::new();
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
                    let total = p.len();
                    let start: usize = hdrs
                        .get("range")
                        .and_then(|r| r.strip_prefix("bytes="))
                        .and_then(|s| s.split_once('-'))
                        .and_then(|(s, _)| s.parse().ok())
                        .unwrap_or(0);
                    let end = (start + 999).min(total - 1);
                    let slice = &p[start..=end];
                    // Intentionally omit Accept-Ranges to verify 206 handoff sets supports_range=true
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        slice.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(slice).await;
                });
            }
        });

        let dir = tempdir().unwrap();
        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/modeb206.bin"),
            dir.path().to_path_buf(),
            "modeb206.bin",
        );
        opts.total_bytes = 0; // Triggers Mode B Stream-First
        opts.desired_chunks = 4;

        let out = download_http(opts).await.unwrap();
        assert_eq!(out.total_bytes, 5000);
        assert_eq!(out.downloaded_bytes, 5000);
        assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);

        // 2. Live Mode B 206 with non-zero cr_start MUST be rejected before writing offset 0
        for (idx, cr_hdr) in [
            Some("Content-Range: bytes 100-1099/5000\r\n"),
            None,
        ]
        .into_iter()
        .enumerate()
        {
            let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bad_port = bad_listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = bad_listener.accept().await {
                    let mut reader = BufReader::new(&mut sock);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    drop(reader);
                    let cr = cr_hdr.unwrap_or("");
                    let body = vec![0xA5u8; 1000];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\n{cr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                }
            });

            let verdict = Arc::new(Mutex::new(None::<bool>));
            let v_cb = verdict.clone();
            let mut bad_opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{bad_port}/bad_modeb_{idx}.bin"),
                dir.path().to_path_buf(),
                format!("bad_modeb_{idx}.bin"),
            );
            bad_opts.total_bytes = 0; // Mode B
            bad_opts.desired_chunks = 4;
            bad_opts.on_preintercept = Some(Arc::new(move |ok, _| {
                *v_cb.lock() = Some(ok);
            }));

            let err = download_http(bad_opts).await.unwrap_err();
            assert!(
                matches!(err, NetError::Other(_)),
                "Mode B case {idx} must reject invalid 206, got: {err:?}"
            );
            assert_eq!(*verdict.lock(), Some(false));
            assert!(!dir.path().join(format!("bad_modeb_{idx}.bin")).exists());
            assert!(!dir.path().join(format!("bad_modeb_{idx}.bin.aetherpart")).exists());
        }
    }

    #[tokio::test]
    async fn mode_b_and_mode_c_reject_non_200_206_statuses_and_preserve_part_file() {
        for (status_code, status_line) in [
            (204u16, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"),
            (302u16, "HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            (304u16, "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n"),
        ] {
            // 1. Mode B (Stream-First): must reject without firing positive verdict or creating files
            let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port_b = listener_b.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener_b.accept().await {
                    let mut reader = BufReader::new(&mut sock);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    drop(reader);
                    let _ = sock.write_all(status_line.as_bytes()).await;
                }
            });

            let dir_b = tempdir().unwrap();
            let verdicts_b = Arc::new(Mutex::new(Vec::<bool>::new()));
            let vb_cb = verdicts_b.clone();
            let mut opts_b = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{port_b}/modeb_{status_code}.bin"),
                dir_b.path().to_path_buf(),
                format!("modeb_{status_code}.bin"),
            );
            opts_b.total_bytes = 0; // Triggers Mode B Stream-First
            opts_b.desired_chunks = 4;
            opts_b.on_preintercept = Some(Arc::new(move |ok, _| {
                vb_cb.lock().push(ok);
            }));

            let err_b = download_http(opts_b).await.unwrap_err();
            assert!(
                matches!(err_b, NetError::Other(ref m) if m.contains(&status_code.to_string())),
                "Mode B must reject HTTP {status_code}, got: {err_b:?}"
            );
            assert_eq!(
                *verdicts_b.lock(),
                vec![false],
                "Mode B must emit negative pre-intercept verdict on HTTP {status_code}"
            );
            assert!(!dir_b.path().join(format!("modeb_{status_code}.bin")).exists());
            assert!(!dir_b.path().join(format!("modeb_{status_code}.bin.aetherpart")).exists());

            // 2. Mode C (Single-Stream resume): must reject and NEVER unlink/truncate existing .aetherpart
            let listener_c = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port_c = listener_c.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener_c.accept().await {
                    let mut reader = BufReader::new(&mut sock);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    drop(reader);
                    let _ = sock.write_all(status_line.as_bytes()).await;
                }
            });

            let dir_c = tempdir().unwrap();
            let fname_c = format!("modec_{status_code}.bin");
            let part_c = dir_c.path().join(format!("{fname_c}.aetherpart"));
            let sentinel = b"MODE-C-RESUMED-PROGRESS-SENTINEL";
            fs::write(&part_c, sentinel).unwrap();

            let verdicts_c = Arc::new(Mutex::new(Vec::<bool>::new()));
            let vc_cb = verdicts_c.clone();
            let mut opts_c = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{port_c}/{fname_c}"),
                dir_c.path().to_path_buf(),
                fname_c.clone(),
            );
            opts_c.supports_range = true;
            opts_c.desired_chunks = 1;
            opts_c.on_preintercept = Some(Arc::new(move |ok, _| {
                vc_cb.lock().push(ok);
            }));

            let err_c = download_http(opts_c).await.unwrap_err();
            assert!(
                matches!(err_c, NetError::Other(ref m) if m.contains(&status_code.to_string())),
                "Mode C must reject HTTP {status_code}, got: {err_c:?}"
            );
            assert_eq!(
                *verdicts_c.lock(),
                vec![false],
                "Mode C must emit negative pre-intercept verdict on HTTP {status_code}"
            );
            assert!(!dir_c.path().join(&fname_c).exists());
            assert_eq!(
                fs::read(&part_c).unwrap(),
                sentinel,
                "Mode C must preserve pre-existing .aetherpart bytes on HTTP {status_code}"
            );
        }
    }

    #[tokio::test]
    async fn download_http_sanitizes_traversal_filename_and_never_touches_outside_part() {
        let (payload, expected_sha) = make_payload(2048);
        let payload_arc = Arc::new(payload);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let p_srv = payload_arc.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let p = p_srv.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    drop(reader);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        p.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&p).await;
                });
            }
        });

        let root = tempdir().unwrap();
        let save_dir = root.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();

        // Case 1: non-empty pre-existing .aetherpart outside save_dir
        let outside_nonempty = root.path().join("evil_outside.bin.aetherpart");
        let sentinel = b"OUTSIDE-HTTP-PART-SENTINEL-MUST-SURVIVE";
        fs::write(&outside_nonempty, sentinel).unwrap();

        let mut opts1 = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/file1.bin"),
            save_dir.clone(),
            "../evil_outside.bin",
        );
        opts1.desired_chunks = 1;
        let out1 = download_http(opts1).await.unwrap();
        assert_eq!(out1.filename, "evil_outside.bin");
        assert_eq!(out1.final_path, save_dir.join("evil_outside.bin"));
        assert_eq!(compute_file_sha256(&out1.final_path).unwrap(), expected_sha);
        assert!(!root.path().join("evil_outside.bin").exists());
        assert_eq!(
            fs::read(&outside_nonempty).unwrap(),
            sentinel,
            "outside non-empty .aetherpart must never be resumed, truncated, or unlinked"
        );

        // Case 2: 0-byte pre-existing .aetherpart outside save_dir (must NOT be unlinked by zero-len cleanup!)
        let outside_zero = root.path().join("evil_zero.bin.aetherpart");
        fs::write(&outside_zero, b"").unwrap();

        let mut opts2 = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/file2.bin"),
            save_dir.clone(),
            "../evil_zero.bin",
        );
        opts2.desired_chunks = 1;
        let out2 = download_http(opts2).await.unwrap();
        assert_eq!(out2.filename, "evil_zero.bin");
        assert_eq!(out2.final_path, save_dir.join("evil_zero.bin"));
        assert_eq!(compute_file_sha256(&out2.final_path).unwrap(), expected_sha);
        assert!(!root.path().join("evil_zero.bin").exists());
        assert!(
            outside_zero.exists(),
            "outside 0-byte .aetherpart must never be unlinked"
        );
    }

    #[tokio::test]
    async fn mode_b_cross_origin_redirect_strips_credentials_on_probe_workers_and_handoff() {
        // 1. Direct unit checks on build_post_redirect_headers
        let mut raw_extra = HashMap::new();
        raw_extra.insert("Authorization".into(), "Bearer secret".into());
        raw_extra.insert("Proxy-Authorization".into(), "Basic cHJveHk6cHc=".into());
        raw_extra.insert("Sec-Fetch-Site".into(), "same-origin".into());
        raw_extra.insert("cOoKiE".into(), "stale=1".into());
        raw_extra.insert("X-Trace".into(), "ok".into());

        // Same origin (even with trailing dot): keeps auth + replaces case-variant cookie with resolved cookie
        let same_hdrs = build_post_redirect_headers(
            "https://cdn.example.com./a",
            "https://cdn.example.com/b",
            &raw_extra,
            "fresh=2",
        );
        assert_eq!(
            same_hdrs.get("Authorization").map(String::as_str),
            Some("Bearer secret")
        );
        assert_eq!(
            same_hdrs.get("Proxy-Authorization").map(String::as_str),
            Some("Basic cHJveHk6cHc=")
        );
        assert_eq!(
            same_hdrs.get("Cookie").map(String::as_str),
            Some("fresh=2")
        );
        assert_eq!(
            same_hdrs
                .keys()
                .filter(|k| k.eq_ignore_ascii_case("cookie"))
                .count(),
            1
        );

        // Same origin with empty resolved cookie: no stale cookie header leaks
        let same_no_cookie = build_post_redirect_headers(
            "https://cdn.example.com/a",
            "https://cdn.example.com/b",
            &raw_extra,
            "",
        );
        assert!(!same_no_cookie.keys().any(|k| k.eq_ignore_ascii_case("cookie")));

        // Cross-origin or unparseable URL: strips Authorization, Proxy-Authorization, Sec-Fetch-Site, Cookie
        for (u0, u1) in [
            ("http://127.0.0.1:8001/a", "http://127.0.0.1:8002/b"),
            ("https://origin.example/a", "http://origin.example/a"),
            ("not a url", "not a url"),
        ] {
            let cross = build_post_redirect_headers(u0, u1, &raw_extra, "");
            assert!(!cross.keys().any(|k| k.eq_ignore_ascii_case("authorization")));
            assert!(!cross
                .keys()
                .any(|k| k.eq_ignore_ascii_case("proxy-authorization")));
            assert!(!cross.keys().any(|k| k.eq_ignore_ascii_case("sec-fetch-site")));
            assert!(!cross.keys().any(|k| k.eq_ignore_ascii_case("cookie")));
            assert_eq!(cross.get("X-Trace").map(String::as_str), Some("ok"));
        }

        // 2. Live Mode B cross-origin + cross-site redirect covering:
        //    - initial redirected GET
        //    - background tail Range probe
        //    - middle Range workers
        //    - StreamFirstHandoff::MultiChunk (forced via one transient 500 on first middle worker)
        //    - StreamFirstHandoff::SingleStream (forced via truncated conn0 stream)
        let (split_payload, split_sha) = make_payload(2 * 1024 * 1024);
        let (single_payload, single_sha) = make_payload(16 * 1024);
        let split_arc = Arc::new(split_payload);
        let single_arc = Arc::new(single_payload);

        type CapturedReq = (String, HashMap<String, String>);
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = listener_b.local_addr().unwrap().port();
        let observed_b: Arc<Mutex<Vec<CapturedReq>>> = Arc::new(Mutex::new(Vec::new()));
        let split_range_seq = Arc::new(AtomicUsize::new(0));
        let single_req_seq = Arc::new(AtomicUsize::new(0));

        let obs_b_srv = observed_b.clone();
        let split_srv = split_arc.clone();
        let single_srv = single_arc.clone();
        let split_rseq_srv = split_range_seq.clone();
        let single_seq_srv = single_req_seq.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener_b.accept().await {
                let obs = obs_b_srv.clone();
                let split_p = split_srv.clone();
                let single_p = single_srv.clone();
                let split_rseq = split_rseq_srv.clone();
                let single_seq = single_seq_srv.clone();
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
                    let mut hdrs = HashMap::new();
                    loop {
                        let mut line = String::new();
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
                    obs.lock().push((path.clone(), hdrs.clone()));

                    if path == "/split.bin" {
                        let total = split_p.len();
                        if let Some(range_val) = hdrs.get("range") {
                            let ridx = split_rseq.fetch_add(1, Ordering::SeqCst);
                            // Trigger one transient 500 on first middle worker (ridx == 1) to exercise
                            // StreamFirstHandoff::MultiChunk while allowing tail probe (ridx == 0) to split.
                            if ridx == 1 {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                                return;
                            }
                            let spec = range_val.strip_prefix("bytes=").unwrap_or("0-");
                            let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", ""));
                            let start: usize = s_str.parse().unwrap_or(0);
                            let end: usize = e_str
                                .parse()
                                .unwrap_or(total - 1)
                                .min(total - 1);
                            let slice = &split_p[start..=end];
                            let resp = format!(
                                "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                slice.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(slice).await;
                        } else {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            // Write 64 KiB first, pause briefly so background tail probe settles & splits
                            let _ = sock.write_all(&split_p[..65536]).await;
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            let mut off = 65536;
                            while off < total {
                                let end = (off + 65536).min(total);
                                if sock.write_all(&split_p[off..end]).await.is_err() {
                                    break;
                                }
                                off = end;
                            }
                        }
                    } else if path == "/handoff_single.bin" {
                        let total = single_p.len();
                        let seq = single_seq.fetch_add(1, Ordering::SeqCst);
                        if seq == 0 {
                            // Truncate after 4096 bytes to force StreamFirstHandoff::SingleStream
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&single_p[..4096]).await;
                        } else {
                            let start: usize = hdrs
                                .get("range")
                                .and_then(|r| r.strip_prefix("bytes="))
                                .and_then(|s| s.split_once('-'))
                                .and_then(|(s, _)| s.parse().ok())
                                .unwrap_or(0);
                            let slice = &single_p[start..];
                            let resp = format!(
                                "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                total - 1,
                                slice.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(slice).await;
                        }
                    }
                });
            }
        });

        let (listener_a, host_a) = match TcpListener::bind("127.0.0.2:0").await {
            Ok(l) => (l, "127.0.0.2"),
            Err(_) => (TcpListener::bind("127.0.0.1:0").await.unwrap(), "localhost"),
        };
        let port_a = listener_a.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener_a.accept().await {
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
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}{path}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempdir().unwrap();
        let mut sensitive_headers = HashMap::new();
        sensitive_headers.insert("Authorization".into(), "Bearer super-secret-token".into());
        sensitive_headers.insert("Proxy-Authorization".into(), "Basic cHJveHk6c2VjcmV0".into());
        sensitive_headers.insert("cookie".into(), "origin_sid=secret_cookie".into());
        sensitive_headers.insert("Referer".into(), format!("http://{host_a}:{port_a}/page"));
        sensitive_headers.insert("Sec-Fetch-Site".into(), "same-origin".into());
        sensitive_headers.insert("X-Custom-Safe".into(), "keep-me".into());

        // Download A: triggers Mode B dynamic split (probe + middle workers + MultiChunk handoff)
        let mut opts_split = HttpDownloadOptions::simple(
            format!("http://{host_a}:{port_a}/split.bin"),
            dir.path().to_path_buf(),
            "split.bin",
        );
        opts_split.total_bytes = 0; // Triggers Mode B Stream-First
        opts_split.desired_chunks = 4;
        opts_split.extra_headers = sensitive_headers.clone();
        opts_split.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));

        let out_split = download_http(opts_split).await.unwrap();
        assert!(
            out_split.used_stream_first_split,
            "Mode B must perform dynamic split"
        );
        assert_eq!(compute_file_sha256(&out_split.final_path).unwrap(), split_sha);

        // Download B: triggers Mode B -> StreamFirstHandoff::SingleStream
        let mut opts_single = HttpDownloadOptions::simple(
            format!("http://{host_a}:{port_a}/handoff_single.bin"),
            dir.path().to_path_buf(),
            "handoff_single.bin",
        );
        opts_single.total_bytes = 0; // Triggers Mode B Stream-First
        opts_single.desired_chunks = 4;
        opts_single.extra_headers = sensitive_headers;
        opts_single.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));

        let out_single = download_http(opts_single).await.unwrap();
        assert_eq!(
            compute_file_sha256(&out_single.final_path).unwrap(),
            single_sha
        );

        let all_reqs = observed_b.lock().clone();
        let split_reqs: Vec<_> = all_reqs.iter().filter(|(p, _)| p == "/split.bin").collect();
        let single_reqs: Vec<_> = all_reqs
            .iter()
            .filter(|(p, _)| p == "/handoff_single.bin")
            .collect();
        assert!(
            split_reqs.len() >= 4,
            "expected initial + probe + middle workers + MultiChunk handoff requests, got {}",
            split_reqs.len()
        );
        assert!(
            single_reqs.len() >= 2,
            "expected initial + SingleStream handoff Range request, got {}",
            single_reqs.len()
        );

        for (idx, (path, hdrs)) in all_reqs.iter().enumerate() {
            assert!(
                !hdrs.contains_key("authorization"),
                "req #{idx} ({path}) leaked Authorization: {hdrs:?}"
            );
            assert!(
                !hdrs.contains_key("proxy-authorization"),
                "req #{idx} ({path}) leaked Proxy-Authorization: {hdrs:?}"
            );
            assert!(
                !hdrs.contains_key("cookie"),
                "req #{idx} ({path}) leaked cross-site Cookie: {hdrs:?}"
            );
            assert_ne!(
                hdrs.get("sec-fetch-site").map(String::as_str),
                Some("same-origin"),
                "req #{idx} ({path}) leaked stale Sec-Fetch-Site: {hdrs:?}"
            );
            assert_eq!(
                hdrs.get("x-custom-safe").map(String::as_str),
                Some("keep-me"),
                "req #{idx} ({path}) dropped safe custom header: {hdrs:?}"
            );
        }
    }

    #[tokio::test]
    async fn mode_a_resume_html_gate_runs_before_200_206_downshift_and_preserves_part_and_host_caps()
    {
        let total: u64 = 2 * 1024 * 1024;
        let sentinel: Vec<u8> = (0..total as usize)
            .map(|i| ((i.wrapping_mul(17) ^ 0x5A) & 0xFF) as u8)
            .collect();

        for (case_idx, (status_line, etag)) in [
            (
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n",
                "\"etag-v1\"",
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n",
                "",
            ),
            (
                "HTTP/1.1 206 Partial Content\r\nContent-Type: text/html\r\nContent-Range: bytes invalid\r\n",
                "\"etag-v2\"",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(&mut sock);
                        let mut line = String::new();
                        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                            if line == "\r\n" || line == "\n" {
                                break;
                            }
                            line.clear();
                        }
                        drop(reader);
                        let body = b"<html><title>Session Expired</title><body>Please log in</body></html>";
                        let resp = format!(
                            "{status_line}Content-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    });
                }
            });

            let dir = tempdir().unwrap();
            let fname = format!("resume_html_{case_idx}.bin");
            let part = dir.path().join(format!("{fname}.aetherpart"));
            fs::write(&part, &sentinel).unwrap();

            let host_caps = Arc::new(RuntimeHostCapTable::new());
            let verdicts = Arc::new(Mutex::new(Vec::<bool>::new()));
            let v_cb = verdicts.clone();

            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{port}/{fname}"),
                dir.path().to_path_buf(),
                fname.clone(),
            );
            opts.total_bytes = total;
            opts.supports_range = true;
            opts.desired_chunks = 4;
            opts.host_key = "testhost".into();
            opts.etag = etag.into();
            opts.saved_chunks = vec![
                ChunkState {
                    id: 0,
                    start: 0,
                    end: (total / 2) - 1,
                    current: 262_144,
                },
                ChunkState {
                    id: 1,
                    start: total / 2,
                    end: total - 1,
                    current: (total / 2) + 131_072,
                },
            ];
            opts.host_caps = Some(host_caps.clone());
            opts.on_preintercept = Some(Arc::new(move |ok, _| {
                v_cb.lock().push(ok);
            }));

            let err = download_http(opts).await.unwrap_err();
            assert!(
                matches!(err, NetError::HtmlResponse { .. }),
                "case {case_idx}: expected NetError::HtmlResponse, got {err:?}"
            );
            assert_eq!(
                *verdicts.lock(),
                vec![false],
                "case {case_idx}: expected negative pre-intercept verdict"
            );
            assert!(
                !dir.path().join(&fname).exists(),
                "case {case_idx}: final file must not be created"
            );
            assert!(
                part.exists(),
                "case {case_idx}: resumed .aetherpart MUST NOT be unlinked on HTML gate"
            );
            assert_eq!(
                fs::read(&part).unwrap(),
                sentinel,
                "case {case_idx}: resumed .aetherpart bytes MUST remain untouched"
            );
            assert_eq!(
                host_caps.get_cap(&["testhost", "127.0.0.1"]),
                None,
                "case {case_idx}: host_caps MUST NOT be downgraded on HTML gate"
            );
        }
    }

    #[tokio::test]
    async fn download_http_blocks_remote_origin_to_internal_target_and_fires_negative_verdict() {
        let secret_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let secret_port = secret_listener.local_addr().unwrap().port();
        let secret_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = secret_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = secret_listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET")
                    .await;
            }
        });

        for target_url in [
            format!("http://127.0.0.1:{secret_port}/secret"),
            "http://127.0.0.1:1/secret".to_string(),
            "http://169.254.169.254/latest/meta-data/".to_string(),
        ] {
            let dir = tempdir().unwrap();
            let nested_save = dir.path().join("must_not_be_created");
            let verdicts = Arc::new(Mutex::new(Vec::<(bool, String)>::new()));
            let v_cb = verdicts.clone();

            let mut opts = HttpDownloadOptions::simple(
                target_url.clone(),
                nested_save.clone(),
                "secret.bin",
            );
            opts.orig_url = "https://remote.example/f".into();
            opts.on_preintercept = Some(Arc::new(move |ok, msg| {
                v_cb.lock().push((ok, msg.to_string()));
            }));

            let err = download_http(opts).await.unwrap_err();
            assert!(
                matches!(err, NetError::PermanentHttp { status: 403, .. }),
                "expected permanent HTTP 403 for {target_url}, got: {err:?}"
            );
            let recorded = verdicts.lock().clone();
            assert_eq!(recorded.len(), 1, "expected exactly 1 verdict for {target_url}");
            assert!(!recorded[0].0, "verdict must be negative for {target_url}");
            assert!(
                !nested_save.exists(),
                "save_dir must not be created before target URL validation fails"
            );
        }

        assert_eq!(
            secret_hits.load(Ordering::SeqCst),
            0,
            "blocked target must never open a socket to internal listener"
        );
    }

    #[tokio::test]
    async fn on_refresh_url_returning_internal_ip_is_blocked_in_modes_a_b_and_c() {
        // Local HTTP proxy returning 410 Gone so full download_http exercises Mode A, B, and C
        // with a real remote URL without touching external networks.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = proxy_listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    drop(reader);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        let secret_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let secret_port = secret_listener.local_addr().unwrap().port();
        let secret_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = secret_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = secret_listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET")
                    .await;
            }
        });

        let proxy_route = RouteSpec {
            route_id: "test_proxy".into(),
            label: "Test Proxy".into(),
            proxy_url: Some(format!("http://127.0.0.1:{proxy_port}")),
            redacted_url: format!("http://127.0.0.1:{proxy_port}"),
            is_direct: false,
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: proxy_port,
            username: String::new(),
            password: String::new(),
            local_address: None,
        };

        let internal_targets = [
            format!("http://127.0.0.1:{secret_port}/secret"),
            "http://169.254.169.254/latest/meta-data/".to_string(),
        ];

        // Cover Mode A (multi-chunk), Mode B (stream-first), and Mode C (single-stream)
        // for both explicit remote `orig_url` AND empty `orig_url` (guarded via `cur_url`).
        for (mode_name, total_bytes, supports_range, desired_chunks) in [
            ("Mode A", 2 * 1024 * 1024u64, true, 4usize),
            ("Mode B", 0u64, false, 4usize),
            ("Mode C", 0u64, false, 1usize),
        ] {
            for orig_url in ["https://remote.example/page", ""] {
                for refreshed_target in &internal_targets {
                    let dir = tempdir().unwrap();
                    let refresh_calls = Arc::new(AtomicUsize::new(0));
                    let calls_cb = refresh_calls.clone();
                    let target_cb = refreshed_target.clone();

                    let mut opts = HttpDownloadOptions::simple(
                        "http://remote.example/expired.bin",
                        dir.path().to_path_buf(),
                        "expired.bin",
                    );
                    opts.orig_url = orig_url.to_string();
                    opts.route = proxy_route.clone();
                    opts.total_bytes = total_bytes;
                    opts.supports_range = supports_range;
                    opts.desired_chunks = desired_chunks;
                    opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
                    opts.on_refresh_url = Some(Arc::new(move || {
                        let calls = calls_cb.clone();
                        let tgt = target_cb.clone();
                        Box::pin(async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Some((tgt, HashMap::new()))
                        })
                    }));

                    let err = download_http(opts).await.unwrap_err();
                    assert_eq!(
                        refresh_calls.load(Ordering::SeqCst),
                        1,
                        "{mode_name} (orig={orig_url:?}): on_refresh_url must be invoked once"
                    );
                    assert!(
                        matches!(err, NetError::PermanentHttp { status: 403, .. }),
                        "{mode_name} (orig={orig_url:?}, refreshed={refreshed_target}): expected permanent HTTP 403, got: {err:?}"
                    );
                }
            }
        }

        assert_eq!(
            secret_hits.load(Ordering::SeqCst),
            0,
            "refreshed internal URL must never receive a request in Mode A/B/C"
        );
    }

    #[test]
    fn validate_refreshed_http_url_blocks_remote_cur_to_internal_even_with_internal_origin() {
        let err_meta = validate_refreshed_http_url(
            "http://127.0.0.1:8080/a",
            "https://cdn.example.com/b",
            "http://169.254.169.254/latest/meta-data/",
        )
        .unwrap_err();
        assert!(
            matches!(err_meta, NetError::PermanentHttp { status: 403, .. }),
            "expected 403 for internal orig -> remote cur -> metadata refreshed, got: {err_meta:?}"
        );

        let err_lb = validate_refreshed_http_url(
            "http://127.0.0.1:8080/a",
            "https://cdn.example.com/b",
            "http://127.0.0.1:9000/secret",
        )
        .unwrap_err();
        assert!(
            matches!(err_lb, NetError::PermanentHttp { status: 403, .. }),
            "expected 403 for internal orig -> remote cur -> loopback refreshed, got: {err_lb:?}"
        );

        // Legitimate internal -> internal and remote -> remote refreshes remain allowed
        assert!(validate_refreshed_http_url(
            "http://127.0.0.1:8080/a",
            "http://127.0.0.1:8080/a",
            "http://127.0.0.1:8080/b",
        )
        .is_ok());
        assert!(validate_refreshed_http_url(
            "http://127.0.0.1:8080/a",
            "https://cdn.example.com/b",
            "https://cdn2.example.com/c",
        )
        .is_ok());
    }

    #[tokio::test]
    async fn download_http_redirect_hop_guard_blocks_initial_url_redirects_and_refresh_across_modes()
    {
        // A. Initial URL rejected by redirect_hop_guard BEFORE creating dirs/files/sockets
        {
            let dir = tempdir().unwrap();
            let nested_save = dir.path().join("must_not_create_on_guard");
            let verdicts = Arc::new(Mutex::new(Vec::<(bool, String)>::new()));
            let v_cb = Arc::clone(&verdicts);

            let mut opts = HttpDownloadOptions::simple(
                "https://third-party.example/file.bin",
                nested_save.clone(),
                "blocked.bin",
            );
            opts.redirect_hop_guard = Some(Arc::new(|u: &str| {
                if is_loopback_url(u) {
                    Ok(())
                } else {
                    Err(format!("Always-Proxy blocked {u}"))
                }
            }));
            opts.on_preintercept = Some(Arc::new(move |ok, msg| {
                v_cb.lock().push((ok, msg.to_string()));
            }));

            let err = download_http(opts).await.unwrap_err();
            assert!(
                matches!(err, NetError::ProxyRequired(_)),
                "expected NetError::ProxyRequired on guarded initial URL, got: {err:?}"
            );
            let recorded = verdicts.lock().clone();
            assert_eq!(recorded.len(), 1);
            assert!(!recorded[0].0, "verdict must be negative on guarded initial URL");
            assert!(
                !nested_save.exists(),
                "save_dir must not be created when initial URL fails redirect_hop_guard"
            );
        }

        // B. Loopback server returning 302 Location: https://third-party.example/file.bin
        // across Mode A, Mode B (conn 0), and Mode C
        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_port = redir_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = redir_listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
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

                    if path == "/redir" {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 302 Found\r\nLocation: https://third-party.example/file.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    } else if path == "/expired" {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    } else if path == "/mode_b_probe_redir" {
                        if has_range {
                            // Tail Range probe redirects to non-loopback -> MUST fail closed with ProxyRequired!
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 302 Found\r\nLocation: https://third-party.example/tail.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        } else {
                            // Conn 0 streams 2 MiB slowly so background probe_handle fires and hits the 302
                            let total = 2 * 1024 * 1024usize;
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                            );
                            if sock.write_all(hdr.as_bytes()).await.is_ok() {
                                let chunk = vec![0xABu8; 64 * 1024];
                                for _ in 0..(total / chunk.len()) {
                                    if sock.write_all(&chunk).await.is_err() {
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(25)).await;
                                }
                            }
                        }
                    }
                });
            }
        });

        let make_loopback_guard = || -> (RedirectHopGuardCallback, Arc<Mutex<Vec<String>>>) {
            let checked = Arc::new(Mutex::new(Vec::<String>::new()));
            let checked_cb = Arc::clone(&checked);
            let guard: RedirectHopGuardCallback = Arc::new(move |u: &str| {
                checked_cb.lock().push(u.to_string());
                if is_loopback_url(u) {
                    Ok(())
                } else {
                    Err(format!("Always-Proxy blocked non-loopback hop: {u}"))
                }
            });
            (guard, checked)
        };

        // 1. 302 redirect blocked in Mode A, Mode B, and Mode C
        for (mode_name, total_bytes, supports_range, desired_chunks) in [
            ("Mode A", 2 * 1024 * 1024u64, true, 4usize),
            ("Mode B", 0u64, false, 4usize),
            ("Mode C", 0u64, false, 1usize),
        ] {
            let dir = tempdir().unwrap();
            let (guard, checked) = make_loopback_guard();
            let verdicts = Arc::new(Mutex::new(Vec::<bool>::new()));
            let v_cb = Arc::clone(&verdicts);

            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{redir_port}/redir"),
                dir.path().to_path_buf(),
                "redir.bin",
            );
            opts.total_bytes = total_bytes;
            opts.supports_range = supports_range;
            opts.desired_chunks = desired_chunks;
            opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
            opts.redirect_hop_guard = Some(guard);
            opts.on_preintercept = Some(Arc::new(move |ok, _| {
                v_cb.lock().push(ok);
            }));

            let err = download_http(opts).await.unwrap_err();
            assert!(
                matches!(err, NetError::ProxyRequired(_)),
                "{mode_name}: expected NetError::ProxyRequired on 302 redirect, got: {err:?}"
            );
            assert!(
                checked
                    .lock()
                    .iter()
                    .any(|u| u == "https://third-party.example/file.bin"),
                "{mode_name}: guard should have inspected redirected URL"
            );
            assert_eq!(
                *verdicts.lock(),
                vec![false],
                "{mode_name}: expected negative pre-intercept verdict on guarded redirect"
            );
        }

        // 2. Mode B background tail probe 302 redirect MUST abort with ProxyRequired (not swallowed!)
        {
            let dir = tempdir().unwrap();
            let (guard, checked) = make_loopback_guard();
            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{redir_port}/mode_b_probe_redir"),
                dir.path().to_path_buf(),
                "probe_redir.bin",
            );
            opts.total_bytes = 0;
            opts.supports_range = false;
            opts.desired_chunks = 4;
            opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
            opts.redirect_hop_guard = Some(guard);

            let err = download_http(opts).await.unwrap_err();
            assert!(
                matches!(err, NetError::ProxyRequired(_)),
                "Mode B probe_handle 302 MUST propagate NetError::ProxyRequired, got: {err:?}"
            );
            assert!(
                checked
                    .lock()
                    .iter()
                    .any(|u| u == "https://third-party.example/tail.bin"),
                "Mode B probe_handle guard must inspect tail redirect URL"
            );
            assert!(
                !dir.path().join("probe_redir.bin").exists(),
                "aborted Mode B probe must not promote final file"
            );
        }

        // 3. on_refresh_url returning a guarded URL MUST return ProxyRequired in Modes A, B, and C
        for (mode_name, total_bytes, supports_range, desired_chunks) in [
            ("Mode A", 2 * 1024 * 1024u64, true, 4usize),
            ("Mode B", 0u64, false, 4usize),
            ("Mode C", 0u64, false, 1usize),
        ] {
            let dir = tempdir().unwrap();
            let (guard, checked) = make_loopback_guard();
            let refresh_calls = Arc::new(AtomicUsize::new(0));
            let calls_cb = Arc::clone(&refresh_calls);

            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{redir_port}/expired"),
                dir.path().to_path_buf(),
                "refreshed.bin",
            );
            opts.total_bytes = total_bytes;
            opts.supports_range = supports_range;
            opts.desired_chunks = desired_chunks;
            opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
            opts.redirect_hop_guard = Some(guard);
            opts.on_refresh_url = Some(Arc::new(move || {
                let calls = Arc::clone(&calls_cb);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Some((
                        "https://third-party.example/refreshed.bin".to_string(),
                        HashMap::new(),
                    ))
                })
            }));

            let err = download_http(opts).await.unwrap_err();
            assert_eq!(
                refresh_calls.load(Ordering::SeqCst),
                1,
                "{mode_name}: on_refresh_url must be called once"
            );
            assert!(
                matches!(err, NetError::ProxyRequired(_)),
                "{mode_name}: expected NetError::ProxyRequired on guarded refresh URL, got: {err:?}"
            );
            assert!(
                checked
                    .lock()
                    .iter()
                    .any(|u| u == "https://third-party.example/refreshed.bin"),
                "{mode_name}: guard should have inspected refreshed URL"
            );
        }
    }

    #[tokio::test]
    async fn mode_b_and_mode_c_rebuild_client_on_loopback_to_remote_refresh() {
        // Loopback origin returns 410 Gone; on_refresh_url returns remote URL served via mock proxy.
        // Without rebuilding client0/client on loopback->remote transition, the stale direct client
        // would skip the proxy and fail DNS resolution on `remote.example`.
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin_listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    drop(reader);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_srv = Arc::clone(&proxy_hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = proxy_listener.accept().await {
                let hits = Arc::clone(&proxy_hits_srv);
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
                    hits.fetch_add(1, Ordering::SeqCst);
                    let body = b"PROXIED_REFRESH_OK";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                });
            }
        });

        let proxy_route = RouteSpec {
            route_id: "test_proxy".into(),
            label: "Test Proxy".into(),
            proxy_url: Some(format!("http://127.0.0.1:{proxy_port}")),
            redacted_url: format!("http://127.0.0.1:{proxy_port}"),
            is_direct: false,
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: proxy_port,
            username: String::new(),
            password: String::new(),
            local_address: None,
        };

        for (mode_name, desired_chunks) in [("Mode B", 4usize), ("Mode C", 1usize)] {
            let dir = tempdir().unwrap();
            let before_hits = proxy_hits.load(Ordering::SeqCst);

            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{origin_port}/expired.bin"),
                dir.path().to_path_buf(),
                "rebuilt.bin",
            );
            opts.route = proxy_route.clone();
            opts.total_bytes = 0;
            opts.supports_range = false;
            opts.desired_chunks = desired_chunks;
            opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
            opts.on_refresh_url = Some(Arc::new(|| {
                Box::pin(async move {
                    Some((
                        "http://remote.example/refreshed.bin".to_string(),
                        HashMap::new(),
                    ))
                })
            }));

            let out = download_http(opts)
                .await
                .unwrap_or_else(|e| panic!("{mode_name}: expected proxied refresh to succeed, got: {e:?}"));
            assert_eq!(fs::read(&out.final_path).unwrap(), b"PROXIED_REFRESH_OK");
            assert_eq!(
                proxy_hits.load(Ordering::SeqCst),
                before_hits + 1,
                "{mode_name}: refreshed remote URL must route through rebuilt proxied client"
            );
        }
    }

    #[test]
    fn mode_b_collect_stream_first_errors_prioritizes_conn0_and_worker_fatal_errors() {
        // 1. conn0 ProxyTransport error is lifted into errs so it is never masked by handoff
        let worker_errors = Mutex::new(Vec::new());
        let mut conn0_err = Some(NetError::ProxyTransport("proxy tunnel reset".into()));
        let mut errs = collect_stream_first_errors(&worker_errors, None, &mut conn0_err);
        assert!(conn0_err.is_none());
        assert!(matches!(
            take_highest_priority_http_error(&mut errs),
            Some(NetError::ProxyTransport(_))
        ));

        // 2. Worker QuotaCooldown beats conn0_flush_err InsufficientDiskSpace via unified priority scan
        let worker_errors = Mutex::new(vec![NetError::QuotaCooldown {
            wait_seconds: 120.0,
            exact: true,
            reason: "HTTP 509".into(),
        }]);
        let mut conn0_err = Some(NetError::ProxyTransport("407".into()));
        let mut errs = collect_stream_first_errors(
            &worker_errors,
            Some(NetError::InsufficientDiskSpace("disk full".into())),
            &mut conn0_err,
        );
        assert!(matches!(
            take_highest_priority_http_error(&mut errs),
            Some(NetError::QuotaCooldown { .. })
        ));
        assert!(matches!(
            take_highest_priority_http_error(&mut errs),
            Some(NetError::InsufficientDiskSpace(_))
        ));
        assert!(matches!(
            take_highest_priority_http_error(&mut errs),
            Some(NetError::ProxyTransport(_))
        ));
        assert!(take_highest_priority_http_error(&mut errs).is_none());

        // 3. Transient conn0_err (NetError::Other) stays in conn0_err for SingleStream handoff,
        //    while non-ENOSPC local disk flush errors in conn0_flush_err surface immediately in errs
        let worker_errors = Mutex::new(Vec::new());
        let mut conn0_err = Some(NetError::Other("connection reset by peer".into()));
        let errs = collect_stream_first_errors(&worker_errors, None, &mut conn0_err);
        assert!(errs.is_empty());
        assert!(matches!(conn0_err, Some(NetError::Other(_))));

        let worker_errors = Mutex::new(Vec::new());
        let mut conn0_err = None;
        let errs = collect_stream_first_errors(
            &worker_errors,
            Some(NetError::Other("Disk write error: EIO".into())),
            &mut conn0_err,
        );
        assert_eq!(errs.len(), 1);
        assert!(matches!(&errs[0], NetError::Other(m) if m.contains("Disk write error")));

        // 4. Full 6-tier priority ordering:
        //    QuotaCooldown > InsufficientDiskSpace > ProxyRequired > PermanentHttp > HtmlResponse > ProxyTransport
        let mut ranked = vec![
            NetError::Other("transient".into()),
            NetError::ProxyTransport("407".into()),
            NetError::HtmlResponse {
                status: 200,
                challenge_detected: None,
                snippet: "<html>".into(),
            },
            NetError::permanent_http(404, "not found"),
            NetError::ProxyRequired("policy".into()),
            NetError::InsufficientDiskSpace("enospc".into()),
            NetError::QuotaCooldown {
                wait_seconds: 60.0,
                exact: true,
                reason: "quota".into(),
            },
        ];
        assert!(matches!(
            take_highest_priority_http_error(&mut ranked),
            Some(NetError::QuotaCooldown { .. })
        ));
        assert!(matches!(
            take_highest_priority_http_error(&mut ranked),
            Some(NetError::InsufficientDiskSpace(_))
        ));
        assert!(matches!(
            take_highest_priority_http_error(&mut ranked),
            Some(NetError::ProxyRequired(_))
        ));
        assert!(matches!(
            take_highest_priority_http_error(&mut ranked),
            Some(NetError::PermanentHttp { status: 404, .. })
        ));
        assert!(matches!(
            take_highest_priority_http_error(&mut ranked),
            Some(NetError::HtmlResponse { status: 200, .. })
        ));
        assert!(matches!(
            take_highest_priority_http_error(&mut ranked),
            Some(NetError::ProxyTransport(_))
        ));
        assert!(take_highest_priority_http_error(&mut ranked).is_none());

        // 5. Mode B finalization: fatal/policy errors win ahead of pause_token when !cancel_token,
        //    transient Other errors yield Paused, and cancel_token always wins as Cancelled.
        for fatal_case in [
            NetError::InsufficientDiskSpace("disk full".into()),
            NetError::permanent_http(404, "not found"),
            NetError::ProxyTransport("proxy tunnel reset".into()),
        ] {
            let mut errs = vec![NetError::Other("transient".into()), fatal_case];
            let resolved = resolve_stream_first_fatal_or_stop(&mut errs, false, true);
            assert!(
                matches!(
                    resolved,
                    Some(
                        NetError::InsufficientDiskSpace(_)
                            | NetError::PermanentHttp { status: 404, .. }
                            | NetError::ProxyTransport(_)
                    )
                ),
                "fatal/policy error must win ahead of Paused when !cancel_token, got: {resolved:?}"
            );
        }

        let mut transient_only = vec![NetError::Other("connection reset".into())];
        assert!(matches!(
            resolve_stream_first_fatal_or_stop(&mut transient_only, false, true),
            Some(NetError::Paused)
        ));

        let mut cancelled_with_fatal = vec![
            NetError::InsufficientDiskSpace("disk full".into()),
            NetError::permanent_http(404, "not found"),
            NetError::ProxyTransport("proxy reset".into()),
        ];
        assert!(matches!(
            resolve_stream_first_fatal_or_stop(&mut cancelled_with_fatal, true, true),
            Some(NetError::Cancelled)
        ));
        assert!(matches!(
            resolve_stream_first_fatal_or_stop(&mut cancelled_with_fatal, true, false),
            Some(NetError::Cancelled)
        ));
    }

    #[tokio::test]
    async fn mode_b_dynamic_worker_classifies_509_quota429_404_410_html_and_proxied_407_without_mode_a_handoff()
    {
        const TOTAL: usize = 2 * 1024 * 1024;
        // With max_chunks=3, tail_size = (TOTAL / 3).max(128 KiB) = 699_050; last_start = 1_398_102.
        const TAIL_START: usize = TOTAL - (TOTAL / 3);
        let payload = Arc::new(
            (0..TOTAL)
                .map(|i| ((i.wrapping_mul(31)) & 0xFF) as u8)
                .collect::<Vec<u8>>(),
        );

        fn parse_req_range(hdr: &str) -> Option<(usize, usize)> {
            let s = hdr.trim().strip_prefix("bytes=")?;
            let (a, b) = s.split_once('-')?;
            let start = a.trim().parse::<usize>().ok()?;
            let end = if b.trim().is_empty() {
                TOTAL - 1
            } else {
                b.trim().parse::<usize>().ok()?
            };
            Some((start, end.min(TOTAL - 1)))
        }

        async fn serve_mode_b_conn(
            mut sock: tokio::net::TcpStream,
            payload: Arc<Vec<u8>>,
            mid_hits: Arc<AtomicUsize>,
            path: String,
            range_hdr: Option<String>,
        ) {
            if path == "/fresh" {
                if let Some((start, end)) = range_hdr.as_deref().and_then(parse_req_range) {
                    let len = end - start + 1;
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {start}-{end}/{TOTAL}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_ok() {
                        let _ = sock.write_all(&payload[start..=end]).await;
                    }
                } else {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {TOTAL}\r\nConnection: close\r\n\r\n"
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_ok() {
                        let _ = sock.write_all(&payload).await;
                    }
                }
                return;
            }

            let Some((start, end)) = range_hdr.as_deref().and_then(parse_req_range) else {
                // Conn 0: send 64 KiB immediately so need_probe_wait triggers, then drip slowly
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {TOTAL}\r\nConnection: close\r\n\r\n"
                );
                if sock.write_all(hdr.as_bytes()).await.is_err() {
                    return;
                }
                let first = 64 * 1024;
                if sock.write_all(&payload[..first]).await.is_err() {
                    return;
                }
                let mut off = first;
                while off < TOTAL {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let n = (32 * 1024).min(TOTAL - off);
                    if sock.write_all(&payload[off..off + n]).await.is_err() {
                        break;
                    }
                    off += n;
                }
                return;
            };

            if start == TAIL_START && end == TOTAL - 1 {
                // Tail probe: respond immediately with valid 206 headers, then drip slowly
                let len = end - start + 1;
                let hdr = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {start}-{end}/{TOTAL}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                );
                if sock.write_all(hdr.as_bytes()).await.is_err() {
                    return;
                }
                let mut off = start;
                while off <= end {
                    let n = (16 * 1024).min(end - off + 1);
                    if sock.write_all(&payload[off..off + n]).await.is_err() {
                        break;
                    }
                    off += n;
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
                return;
            }

            // Middle dynamic worker request (or Mode A retry if Mode B wrongly handed off!)
            let hit = mid_hits.fetch_add(1, Ordering::SeqCst) + 1;
            if path == "/case_410_refresh" {
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return;
            }

            if hit == 1 {
                let resp: &[u8] = match path.as_str() {
                    "/case_509" => {
                        b"HTTP/1.1 509 Bandwidth Limit Exceeded\r\nX-MEGA-Time-Left: 180\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    "/case_429_quota" => {
                        b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    "/case_404" => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    "/case_410_no_refresh" => {
                        b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    "/case_200_html" => {
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 42\r\nConnection: close\r\n\r\n<html><body>Please sign in now</body></html>"
                    }
                    "/case_407_proxy" => {
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    _ => b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                };
                let _ = sock.write_all(resp).await;
                return;
            }

            // On hit >= 2, serve valid 206 so any accidental Mode A handoff would succeed instead of failing!
            let len = end - start + 1;
            let hdr = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {start}-{end}/{TOTAL}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
            );
            if sock.write_all(hdr.as_bytes()).await.is_ok() {
                let _ = sock.write_all(&payload[start..=end]).await;
            }
        }

        // Direct loopback server for 509, 429 quota, 404, 410, 200 text/html, and 410+refresh
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mid_hits = Arc::new(AtomicUsize::new(0));
        let mid_hits_srv = Arc::clone(&mid_hits);
        let payload_srv = Arc::clone(&payload);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let hits = Arc::clone(&mid_hits_srv);
                let data = Arc::clone(&payload_srv);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let mut range_hdr = None;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("range")
                        {
                            range_hdr = Some(v.trim().to_string());
                        }
                    }
                    drop(reader);
                    serve_mode_b_conn(sock, data, hits, path, range_hdr).await;
                });
            }
        });

        let make_mode_b_opts = |url: String, dir: &std::path::Path, name: &str| {
            let mut opts = HttpDownloadOptions::simple(url, dir.to_path_buf(), name);
            opts.total_bytes = 0;
            opts.supports_range = false;
            opts.desired_chunks = 3;
            opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
            opts
        };

        // 1. HTTP 509 with X-MEGA-Time-Left -> QuotaCooldown (no Mode A handoff)
        {
            mid_hits.store(0, Ordering::SeqCst);
            let dir = tempdir().unwrap();
            let err = download_http(make_mode_b_opts(
                format!("http://127.0.0.1:{port}/case_509"),
                dir.path(),
                "f509.bin",
            ))
            .await
            .unwrap_err();
            assert!(
                matches!(err, NetError::QuotaCooldown { wait_seconds, exact: true, .. } if (wait_seconds - 180.0).abs() < 1.0),
                "expected QuotaCooldown(180s, exact=true) on Mode B dynamic 509, got: {err:?}"
            );
            assert_eq!(
                mid_hits.load(Ordering::SeqCst),
                1,
                "Mode B dynamic 509 must fast-fail without Mode A handoff"
            );
        }

        // 2. HTTP 429 with Retry-After: 120 -> QuotaCooldown (no Mode A handoff)
        {
            mid_hits.store(0, Ordering::SeqCst);
            let dir = tempdir().unwrap();
            let err = download_http(make_mode_b_opts(
                format!("http://127.0.0.1:{port}/case_429_quota"),
                dir.path(),
                "f429.bin",
            ))
            .await
            .unwrap_err();
            assert!(
                matches!(err, NetError::QuotaCooldown { wait_seconds, exact: true, .. } if (wait_seconds - 120.0).abs() < 1.0),
                "expected QuotaCooldown(120s, exact=true) on Mode B dynamic quota 429, got: {err:?}"
            );
            assert_eq!(
                mid_hits.load(Ordering::SeqCst),
                1,
                "Mode B dynamic quota 429 must fast-fail without Mode A handoff"
            );
        }

        // 3. HTTP 404 -> PermanentHttp(404) (no Mode A handoff)
        {
            mid_hits.store(0, Ordering::SeqCst);
            let dir = tempdir().unwrap();
            let err = download_http(make_mode_b_opts(
                format!("http://127.0.0.1:{port}/case_404"),
                dir.path(),
                "f404.bin",
            ))
            .await
            .unwrap_err();
            assert!(
                matches!(err, NetError::PermanentHttp { status: 404, .. }),
                "expected PermanentHttp(404) on Mode B dynamic 404, got: {err:?}"
            );
            assert_eq!(
                mid_hits.load(Ordering::SeqCst),
                1,
                "Mode B dynamic 404 must fast-fail without Mode A handoff"
            );
        }

        // 4. HTTP 410 without on_refresh_url -> PermanentHttp(410) (no Mode A handoff)
        {
            mid_hits.store(0, Ordering::SeqCst);
            let dir = tempdir().unwrap();
            let err = download_http(make_mode_b_opts(
                format!("http://127.0.0.1:{port}/case_410_no_refresh"),
                dir.path(),
                "f410.bin",
            ))
            .await
            .unwrap_err();
            assert!(
                matches!(err, NetError::PermanentHttp { status: 410, .. }),
                "expected PermanentHttp(410) on Mode B dynamic 410 without refresh callback, got: {err:?}"
            );
            assert_eq!(mid_hits.load(Ordering::SeqCst), 1);
        }

        // 5. HTTP 200 text/html -> HtmlResponse(200) (no Mode A handoff)
        {
            mid_hits.store(0, Ordering::SeqCst);
            let dir = tempdir().unwrap();
            let err = download_http(make_mode_b_opts(
                format!("http://127.0.0.1:{port}/case_200_html"),
                dir.path(),
                "fhtml.bin",
            ))
            .await
            .unwrap_err();
            assert!(
                matches!(err, NetError::HtmlResponse { status: 200, .. }),
                "expected HtmlResponse(200) on Mode B dynamic 200 text/html, got: {err:?}"
            );
            assert_eq!(
                mid_hits.load(Ordering::SeqCst),
                1,
                "Mode B dynamic 200 text/html must fast-fail without Mode A handoff"
            );
        }

        // 6. HTTP 410 WITH on_refresh_url -> hands off cleanly to Mode A so refresh callback succeeds
        {
            mid_hits.store(0, Ordering::SeqCst);
            let dir = tempdir().unwrap();
            let refresh_calls = Arc::new(AtomicUsize::new(0));
            let rc = Arc::clone(&refresh_calls);
            let mut opts = make_mode_b_opts(
                format!("http://127.0.0.1:{port}/case_410_refresh"),
                dir.path(),
                "f410_ok.bin",
            );
            opts.on_refresh_url = Some(Arc::new(move || {
                let rc = Arc::clone(&rc);
                Box::pin(async move {
                    rc.fetch_add(1, Ordering::SeqCst);
                    Some((format!("http://127.0.0.1:{port}/fresh"), HashMap::new()))
                })
            }));
            let out = download_http(opts)
                .await
                .expect("Mode B dynamic 410 with refresh callback should hand off to Mode A and recover");
            assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
            assert_eq!(fs::read(&out.final_path).unwrap(), *payload);
        }

        // 7. Proxied HTTP 407 on Mode B dynamic worker -> ProxyTransport (no Mode A handoff)
        {
            let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_port = proxy_listener.local_addr().unwrap().port();
            let proxy_mid_hits = Arc::new(AtomicUsize::new(0));
            let pmh_srv = Arc::clone(&proxy_mid_hits);
            let payload_p = Arc::clone(&payload);
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = proxy_listener.accept().await {
                    let hits = Arc::clone(&pmh_srv);
                    let data = Arc::clone(&payload_p);
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(&mut sock);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let target = req_line.split_whitespace().nth(1).unwrap_or("/");
                        let path = Url::parse(target)
                            .map(|u| u.path().to_string())
                            .unwrap_or_else(|_| target.to_string());
                        let mut range_hdr = None;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0
                                || line == "\r\n"
                                || line == "\n"
                            {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("range")
                            {
                                range_hdr = Some(v.trim().to_string());
                            }
                        }
                        drop(reader);
                        serve_mode_b_conn(sock, data, hits, path, range_hdr).await;
                    });
                }
            });

            let dir = tempdir().unwrap();
            let mut opts = make_mode_b_opts(
                "http://remote.example/case_407_proxy".into(),
                dir.path(),
                "f407.bin",
            );
            opts.route = RouteSpec {
                route_id: "test_proxy_407".into(),
                label: "Test Proxy 407".into(),
                proxy_url: Some(format!("http://127.0.0.1:{proxy_port}")),
                redacted_url: format!("http://127.0.0.1:{proxy_port}"),
                is_direct: false,
                scheme: "http".into(),
                host: "127.0.0.1".into(),
                port: proxy_port,
                username: String::new(),
                password: String::new(),
                local_address: None,
            };

            let err = download_http(opts).await.unwrap_err();
            assert!(
                matches!(err, NetError::ProxyTransport(ref m) if m.contains("407")),
                "expected ProxyTransport(407) on Mode B dynamic proxied 407, got: {err:?}"
            );
            assert_eq!(
                proxy_mid_hits.load(Ordering::SeqCst),
                1,
                "Mode B dynamic proxied 407 must fast-fail without Mode A handoff"
            );
        }
    }

    #[tokio::test]
    async fn mode_a_oversized_stale_part_and_chunks_truncates_cleanly_without_trailing_bytes() {
        const OLD_SIZE: usize = 4 * 1024 * 1024;
        const NEW_SIZE: usize = 2 * 1024 * 1024;

        let new_payload: Vec<u8> = (0..NEW_SIZE)
            .map(|i| ((i.wrapping_mul(73) ^ 0x3C) & 0xFF) as u8)
            .collect();
        let expected_sha = hex::encode(Sha256::digest(&new_payload));

        let (url, _total_reqs, _range_reqs) = spawn_mock_http(MockServerCfg {
            payload: Arc::new(new_payload.clone()),
            etag: "\"new-2mib\"".into(),
            support_range: true,
            content_disposition: None,
            html_gate: false,
            delay_chunk0_ms: 0,
        })
        .await;

        let dir = tempdir().unwrap();
        let fname = "shrunk_payload.bin";
        let part = dir.path().join(format!("{fname}.aetherpart"));
        // Pre-populate an oversized 4 MiB .aetherpart with non-zero stale bytes
        fs::write(&part, vec![0xEEu8; OLD_SIZE]).unwrap();

        let mut opts = HttpDownloadOptions::simple(url, dir.path().to_path_buf(), fname);
        opts.total_bytes = NEW_SIZE as u64;
        opts.supports_range = true;
        opts.desired_chunks = 4;
        opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
        // Stale saved_chunks from the previous 4 MiB file trigger `reuse_chunks == false`
        opts.saved_chunks = vec![
            ChunkState {
                id: 0,
                start: 0,
                end: (OLD_SIZE as u64 / 2) - 1,
                current: 512 * 1024,
            },
            ChunkState {
                id: 1,
                start: OLD_SIZE as u64 / 2,
                end: OLD_SIZE as u64 - 1,
                current: (OLD_SIZE as u64 / 2) + 256 * 1024,
            },
        ];

        let out = download_http(opts).await.unwrap();
        assert!(out.used_multi_chunk, "expected Mode A multi-chunk path");
        assert_eq!(out.downloaded_bytes, NEW_SIZE as u64);
        assert_eq!(
            fs::metadata(&out.final_path).unwrap().len(),
            NEW_SIZE as u64,
            "final file must have exact new size with zero trailing stale bytes"
        );
        assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
        assert_eq!(fs::read(&out.final_path).unwrap(), new_payload);
    }

    #[tokio::test]
    async fn mode_b_aborted_worker_short_burst_429_does_not_mask_sibling_error() {
        const TOTAL: usize = 2 * 1024 * 1024;
        // max_chunks = 4 -> tail_size = (TOTAL / 4).max(128 KiB) = 512 KiB; last_start = 1.5 MiB.
        const TAIL_START: usize = TOTAL - (TOTAL / 4);
        let payload = Arc::new(
            (0..TOTAL)
                .map(|i| ((i.wrapping_mul(19)) & 0xFF) as u8)
                .collect::<Vec<u8>>(),
        );

        fn parse_req_range(hdr: &str) -> Option<(usize, usize)> {
            let s = hdr.trim().strip_prefix("bytes=")?;
            let (a, b) = s.split_once('-')?;
            let start = a.trim().parse::<usize>().ok()?;
            let end = if b.trim().is_empty() {
                TOTAL - 1
            } else {
                b.trim().parse::<usize>().ok()?
            };
            Some((start, end.min(TOTAL - 1)))
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mid_hits = Arc::new(AtomicUsize::new(0));
        let first_404_sent = Arc::new(Notify::new());
        let first_404_flag = Arc::new(AtomicBool::new(false));
        let mid_hits_srv = Arc::clone(&mid_hits);
        let first_404_srv = Arc::clone(&first_404_sent);
        let first_404_flag_srv = Arc::clone(&first_404_flag);
        let payload_srv = Arc::clone(&payload);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let hits = Arc::clone(&mid_hits_srv);
                let notify_404 = Arc::clone(&first_404_srv);
                let flag_404 = Arc::clone(&first_404_flag_srv);
                let data = Arc::clone(&payload_srv);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut range_hdr = None;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("range")
                        {
                            range_hdr = Some(v.trim().to_string());
                        }
                    }
                    drop(reader);

                    let Some((start, end)) = range_hdr.as_deref().and_then(parse_req_range) else {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {TOTAL}\r\nConnection: close\r\n\r\n"
                        );
                        if sock.write_all(hdr.as_bytes()).await.is_err() {
                            return;
                        }
                        let first = 64 * 1024;
                        if sock.write_all(&data[..first]).await.is_err() {
                            return;
                        }
                        let mut off = first;
                        while off < TOTAL {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            let n = (32 * 1024).min(TOTAL - off);
                            if sock.write_all(&data[off..off + n]).await.is_err() {
                                break;
                            }
                            off += n;
                        }
                        return;
                    };

                    if start == TAIL_START && end == TOTAL - 1 {
                        let len = end - start + 1;
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {start}-{end}/{TOTAL}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                        );
                        if sock.write_all(hdr.as_bytes()).await.is_err() {
                            return;
                        }
                        let mut off = start;
                        while off <= end {
                            let n = (16 * 1024).min(end - off + 1);
                            if sock.write_all(&data[off..off + n]).await.is_err() {
                                break;
                            }
                            off += n;
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                        return;
                    }

                    let hit = hits.fetch_add(1, Ordering::SeqCst) + 1;
                    if hit == 1 {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        flag_404.store(true, Ordering::Release);
                        notify_404.notify_waiters();
                    } else {
                        // Wait until worker 1's 404 has aborted the transfer (`w_stop() == true`)
                        if !flag_404.load(Ordering::Acquire) {
                            notify_404.notified().await;
                        }
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });

        let dir = tempdir().unwrap();
        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/race_404_429.bin"),
            dir.path().to_path_buf(),
            "race_404_429.bin",
        );
        opts.total_bytes = 0;
        opts.supports_range = false;
        opts.desired_chunks = 4;
        opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));

        let err = download_http(opts).await.unwrap_err();
        assert!(
            matches!(err, NetError::PermanentHttp { status: 404, .. }),
            "short-burst 429 after w_stop() must not fall through to QuotaCooldown and mask PermanentHttp(404), got: {err:?}"
        );
    }

    #[test]
    fn merge_stream_flush_error_preserves_disk_full_over_transient_stream_error() {
        let mut s_err: Option<NetError> = Some(NetError::Other("connection reset".into()));
        merge_stream_flush_error(
            &mut s_err,
            NetError::InsufficientDiskSpace("disk full".into()),
        );
        assert!(
            matches!(s_err, Some(NetError::InsufficientDiskSpace(_))),
            "post-loop ENOSPC flush must override prior transient stream error, got: {s_err:?}"
        );

        let mut proxy_err: Option<NetError> = Some(NetError::ProxyTransport("proxy reset".into()));
        merge_stream_flush_error(&mut proxy_err, NetError::Other("generic io".into()));
        assert!(
            matches!(proxy_err, Some(NetError::ProxyTransport(_))),
            "generic non-fatal flush error must not clobber prior ProxyTransport, got: {proxy_err:?}"
        );

        let mut empty: Option<NetError> = None;
        merge_stream_flush_error(&mut empty, NetError::Other("disk io".into()));
        assert!(matches!(empty, Some(NetError::Other(_))));
    }

    #[tokio::test]
    async fn mode_c_pause_during_send_preserves_existing_part_and_skips_positive_verdict() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let req_seen = Arc::new(Notify::new());
        let allow_reply = Arc::new(Notify::new());
        let drop_conn = Arc::new(AtomicBool::new(false));
        let req_seen_srv = Arc::clone(&req_seen);
        let allow_reply_srv = Arc::clone(&allow_reply);
        let drop_conn_srv = Arc::clone(&drop_conn);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let req_seen_c = Arc::clone(&req_seen_srv);
                let allow_reply_c = Arc::clone(&allow_reply_srv);
                let drop_conn_c = Arc::clone(&drop_conn_srv);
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
                    req_seen_c.notify_one();
                    allow_reply_c.notified().await;
                    if drop_conn_c.load(Ordering::Acquire) {
                        drop(sock);
                        return;
                    }
                    let body = vec![0xAAu8; 256];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_ok() {
                        let _ = sock.write_all(&body).await;
                    }
                });
            }
        });

        let sentinel = b"EXISTING-MODE-C-PART-SENTINEL-MUST-STAY-INTACT".to_vec();

        // 1. Delayed HTTP 200 OK (non-206 full response) arriving after pause_token is set:
        //    must return Err(NetError::Paused), never emit a positive verdict, and preserve .aetherpart!
        {
            drop_conn.store(false, Ordering::Release);
            let dir = tempdir().unwrap();
            let part = dir.path().join("resume_mode_c.bin.aetherpart");
            fs::write(&part, &sentinel).unwrap();

            let verdicts: Arc<Mutex<Vec<(bool, String)>>> = Arc::new(Mutex::new(Vec::new()));
            let verdicts_cb = Arc::clone(&verdicts);
            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{port}/resume_mode_c.bin"),
                dir.path().to_path_buf(),
                "resume_mode_c.bin",
            );
            opts.total_bytes = 256;
            opts.supports_range = true;
            opts.desired_chunks = 1;
            opts.on_preintercept = Some(Arc::new(move |ok, reason| {
                verdicts_cb.lock().push((ok, reason.to_string()));
            }));

            let pause_tok = opts.pause_token.clone();
            let req_seen_w = Arc::clone(&req_seen);
            let allow_reply_w = Arc::clone(&allow_reply);
            let pauser = tokio::spawn(async move {
                req_seen_w.notified().await;
                pause_tok.store(true, Ordering::Release);
                allow_reply_w.notify_one();
            });

            let err = download_http(opts).await.unwrap_err();
            pauser.await.unwrap();
            assert!(
                matches!(err, NetError::Paused),
                "expected NetError::Paused when paused during Mode C send, got: {err:?}"
            );
            let v = verdicts.lock().clone();
            assert!(
                !v.iter().any(|(ok, _)| *ok),
                "positive PreInterceptVerdict must not fire when paused during Mode C send: {v:?}"
            );
            assert_eq!(
                fs::read(&part).unwrap(),
                sentinel,
                "pre-existing .aetherpart bytes must remain untouched when paused during Mode C send"
            );
            assert!(!dir.path().join("resume_mode_c.bin").exists());
        }

        // 2. Transient connection drop after pause_token is set:
        //    must map to Err(NetError::Paused) (not transient NetError::Other) and preserve .aetherpart!
        {
            drop_conn.store(true, Ordering::Release);
            let dir = tempdir().unwrap();
            let part = dir.path().join("resume_mode_c_err.bin.aetherpart");
            fs::write(&part, &sentinel).unwrap();

            let verdicts: Arc<Mutex<Vec<(bool, String)>>> = Arc::new(Mutex::new(Vec::new()));
            let verdicts_cb = Arc::clone(&verdicts);
            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{port}/resume_mode_c_err.bin"),
                dir.path().to_path_buf(),
                "resume_mode_c_err.bin",
            );
            opts.total_bytes = 256;
            opts.supports_range = true;
            opts.desired_chunks = 1;
            opts.on_preintercept = Some(Arc::new(move |ok, reason| {
                verdicts_cb.lock().push((ok, reason.to_string()));
            }));

            let pause_tok = opts.pause_token.clone();
            let req_seen_w = Arc::clone(&req_seen);
            let allow_reply_w = Arc::clone(&allow_reply);
            let pauser = tokio::spawn(async move {
                req_seen_w.notified().await;
                pause_tok.store(true, Ordering::Release);
                allow_reply_w.notify_one();
            });

            let err = download_http(opts).await.unwrap_err();
            pauser.await.unwrap();
            assert!(
                matches!(err, NetError::Paused),
                "expected NetError::Paused on transient send error after Mode C pause, got: {err:?}"
            );
            let v = verdicts.lock().clone();
            assert!(
                !v.iter().any(|(ok, _)| *ok),
                "positive PreInterceptVerdict must not fire on Mode C pause + socket close: {v:?}"
            );
            assert_eq!(fs::read(&part).unwrap(), sentinel);
        }
    }

    #[tokio::test]
    async fn mode_b_pause_during_send_returns_paused_without_positive_verdict() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let req_seen = Arc::new(Notify::new());
        let allow_reply = Arc::new(Notify::new());
        let drop_conn = Arc::new(AtomicBool::new(false));
        let req_seen_srv = Arc::clone(&req_seen);
        let allow_reply_srv = Arc::clone(&allow_reply);
        let drop_conn_srv = Arc::clone(&drop_conn);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let req_seen_c = Arc::clone(&req_seen_srv);
                let allow_reply_c = Arc::clone(&allow_reply_srv);
                let drop_conn_c = Arc::clone(&drop_conn_srv);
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
                    req_seen_c.notify_one();
                    allow_reply_c.notified().await;
                    if drop_conn_c.load(Ordering::Acquire) {
                        drop(sock);
                        return;
                    }
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        2 * 1024 * 1024
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&vec![0xBBu8; 4096]).await;
                });
            }
        });

        // 1. Delayed HTTP 200 OK arriving after pause_token is set during Mode B send:
        //    must return Err(NetError::Paused) without firing a positive verdict or creating .aetherpart!
        {
            drop_conn.store(false, Ordering::Release);
            let dir = tempdir().unwrap();
            let verdicts: Arc<Mutex<Vec<(bool, String)>>> = Arc::new(Mutex::new(Vec::new()));
            let verdicts_cb = Arc::clone(&verdicts);
            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{port}/mode_b_pause.bin"),
                dir.path().to_path_buf(),
                "mode_b_pause.bin",
            );
            opts.total_bytes = 0;
            opts.supports_range = false;
            opts.desired_chunks = 4;
            opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
            opts.on_preintercept = Some(Arc::new(move |ok, reason| {
                verdicts_cb.lock().push((ok, reason.to_string()));
            }));

            let pause_tok = opts.pause_token.clone();
            let req_seen_w = Arc::clone(&req_seen);
            let allow_reply_w = Arc::clone(&allow_reply);
            let pauser = tokio::spawn(async move {
                req_seen_w.notified().await;
                pause_tok.store(true, Ordering::Release);
                allow_reply_w.notify_one();
            });

            let err = download_http(opts).await.unwrap_err();
            pauser.await.unwrap();
            assert!(
                matches!(err, NetError::Paused),
                "expected NetError::Paused when paused during Mode B send, got: {err:?}"
            );
            let v = verdicts.lock().clone();
            assert!(
                !v.iter().any(|(ok, _)| *ok),
                "positive PreInterceptVerdict must not fire when paused during Mode B send: {v:?}"
            );
            assert!(
                !dir.path().join("mode_b_pause.bin.aetherpart").exists(),
                "Mode B pause during send must not create .aetherpart"
            );
        }

        // 2. Transient connection reset after pause_token is set during Mode B send:
        //    must return Err(NetError::Paused) without firing a positive verdict!
        {
            drop_conn.store(true, Ordering::Release);
            let dir = tempdir().unwrap();
            let verdicts: Arc<Mutex<Vec<(bool, String)>>> = Arc::new(Mutex::new(Vec::new()));
            let verdicts_cb = Arc::clone(&verdicts);
            let mut opts = HttpDownloadOptions::simple(
                format!("http://127.0.0.1:{port}/mode_b_pause_err.bin"),
                dir.path().to_path_buf(),
                "mode_b_pause_err.bin",
            );
            opts.total_bytes = 0;
            opts.supports_range = false;
            opts.desired_chunks = 4;
            opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
            opts.on_preintercept = Some(Arc::new(move |ok, reason| {
                verdicts_cb.lock().push((ok, reason.to_string()));
            }));

            let pause_tok = opts.pause_token.clone();
            let req_seen_w = Arc::clone(&req_seen);
            let allow_reply_w = Arc::clone(&allow_reply);
            let pauser = tokio::spawn(async move {
                req_seen_w.notified().await;
                pause_tok.store(true, Ordering::Release);
                allow_reply_w.notify_one();
            });

            let err = download_http(opts).await.unwrap_err();
            pauser.await.unwrap();
            assert!(
                matches!(err, NetError::Paused),
                "expected NetError::Paused on transient send error after Mode B pause, got: {err:?}"
            );
            let v = verdicts.lock().clone();
            assert!(
                !v.iter().any(|(ok, _)| *ok),
                "positive PreInterceptVerdict must not fire on Mode B pause + socket close: {v:?}"
            );
        }
    }
}
