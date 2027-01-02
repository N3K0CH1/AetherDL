// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

//! Multi-mode HTTP/HTTPS download engine:
//! - **Mode A** (`multi_chunk`): Parallel multi-chunk (1..=32) with per-worker HTTP/1.1 TCP
//!   sockets, `Range` + `If-Range`, strict `206` `Content-Range` verification, `If-Range` 200
//!   mismatch clean restart, concurrency step-down (`cur / 2`), dynamic 10s straggler stall
//!   timeout, and dynamic work-stealing via `ChunkPoolCoordinator`.
//! - **Mode B** (`stream_first`): Stream-First dynamic mid-stream splitting (single virgin GET
//!   from byte 0 with background tail Range probe -> preallocate & spawn independent HTTP/1.1
//!   middle workers without ever wasting single-use tokens).
//! - **Mode C** (`single_stream`): Single-stream HTTP with Range resume, transparent
//!   `Content-Encoding` decompression, HTTP 416 handling, `Content-Disposition` rename at byte 0,
//!   HTML/anti-bot detection, pre-intercept fast-fail & verdict firing, and live archive
//!   encryption inspection on first 8 KiB / last 64 KiB.

mod multi_chunk;
mod single_stream;
mod stream_first;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aether_core::fs_io::{
    ReservedTargetGuard, ensure_disk_space, is_enospc, part_path, pread_at,
    reserve_unique_target_filename, safe_replace_async, safe_unlink_async, win_long_fs_path,
};
use aether_core::models::{ChunkState, RouteSpec};
use aether_core::proxy::is_debrid_cdn_url;
use aether_core::security::sanitize_filename;
use futures::StreamExt;
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tokio::sync::Notify;
use url::Url;

use crate::archives::detect_archive_encryption;
use crate::client::{
    HttpClientConfig, decompress_bytes_bounded_chain, detect_captcha_or_challenge,
    get_or_build_http_client, origin_referer, parse_content_encoding_chain_lossy,
    same_normalized_origin,
};
use crate::limiter::TokenBucketLimiter;
use crate::{
    CHUNK_THRESHOLD_BYTES, CancelToken, MAX_CHUNKS, NetError, NetResult, SINGLE_CONNECTION_HOSTS,
    host_matches_token,
};

use multi_chunk::execute_multi_chunk_with_stepdown;
use single_stream::run_single_stream_http;
use stream_first::{StreamFirstHandoff, run_stream_first_http};

#[cfg(test)]
use single_stream::{compute_single_stream_expected_total, compute_single_stream_range_len};
#[cfg(test)]
use stream_first::resolve_stream_first_total_bytes;

/// Fast straggler stall timeout when more than one healthy worker is active (10s).
pub(crate) const STRAGGLER_STALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Solo worker / single-stream stall timeout (30s).
pub(crate) const SOLO_STALL_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(test)]
pub(crate) static TEST_STRAGGLER_TIMEOUT_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[inline]
pub(crate) fn dynamic_stall_timeout(healthy_peer_count: usize) -> Duration {
    if healthy_peer_count > 1 {
        #[cfg(test)]
        {
            let override_ms = TEST_STRAGGLER_TIMEOUT_MS.load(Ordering::Relaxed);
            if override_ms > 0 {
                return Duration::from_millis(override_ms);
            }
        }
        STRAGGLER_STALL_TIMEOUT
    } else {
        SOLO_STALL_TIMEOUT
    }
}

/// Live transfer progress snapshot emitted by HTTP, MEGA, FTP, and yt-dlp engines.
#[derive(Debug, Clone)]
pub struct ProgressUpdate {
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub speed_bps: f64,
    pub eta_seconds: u64,
    pub chunks: Vec<ChunkState>,
}

/// Runtime-discovered transfer metadata checkpoint (filename reservation / Content-Disposition
/// rename, final redirect URL, size, range support, ETag, and Last-Modified) emitted before
/// completion so pause/error resumes never lose progress or orphan `.aetherpart` files.
#[derive(Debug, Clone, Default)]
pub struct MetadataUpdate {
    pub filename: Option<String>,
    pub final_url: Option<String>,
    pub total_bytes: Option<u64>,
    pub supports_range: Option<bool>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

pub type ProgressCallback = Arc<dyn Fn(ProgressUpdate) + Send + Sync>;
pub type MetadataCallback = Arc<dyn Fn(MetadataUpdate) + Send + Sync>;
pub type PreInterceptVerdict = Arc<dyn Fn(bool, &str) + Send + Sync>;
pub type EncryptionDetectedCallback = Arc<dyn Fn(&str) + Send + Sync>;
pub type RefreshUrlCallback =
    Arc<dyn Fn() -> BoxFuture<'static, Option<(String, HashMap<String, String>)>> + Send + Sync>;
pub type RedirectHopGuardCallback = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

// ── Cooperative Instant Pause/Cancel Wait Helpers ──────────────────────────────────────────

/// Result returned by [`wait_or_cancel`].
pub enum StopOrTimeout<T> {
    Ready(T),
    Stopped,
    TimedOut,
}

/// Wait until any of `pause_token`, `cancel_token`, or `extra_abort` becomes `true`.
///
/// Registers `pause_notify`/`cancel_notify` waiters *before* checking the `AtomicBool` flags
/// (zero lost-wakeup window) and also polls the `AtomicBool` flags every 200ms as a fallback
/// for callers that do not trigger a `Notify`.
pub async fn wait_for_stop_signal(
    pause_token: &CancelToken,
    cancel_token: &CancelToken,
    pause_notify: Option<&Arc<Notify>>,
    cancel_notify: Option<&Arc<Notify>>,
    extra_abort: Option<&Arc<AtomicBool>>,
) {
    let is_stopped = || {
        pause_token.load(Ordering::Acquire)
            || cancel_token.load(Ordering::Acquire)
            || extra_abort.is_some_and(|a| a.load(Ordering::Acquire))
    };
    if is_stopped() {
        return;
    }
    loop {
        let pn = pause_notify.map(|n| n.notified());
        let cn = cancel_notify.map(|n| n.notified());
        tokio::pin!(pn);
        tokio::pin!(cn);
        if let Some(p) = pn.as_mut().as_pin_mut() {
            p.enable();
        }
        if let Some(c) = cn.as_mut().as_pin_mut() {
            c.enable();
        }
        if is_stopped() {
            return;
        }
        tokio::select! {
            biased;
            _ = async {
                if let Some(p) = pn.as_pin_mut() {
                    p.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if is_stopped() {
                    return;
                }
            }
            _ = async {
                if let Some(c) = cn.as_pin_mut() {
                    c.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if is_stopped() {
                    return;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                if is_stopped() {
                    return;
                }
            }
        }
    }
}

/// Await `fut`, waking immediately on `pause_notify`/`cancel_notify` (or within 200ms on
/// `AtomicBool` fallback) and optionally bounding execution by `timeout`.
pub async fn wait_or_cancel<F, T>(
    fut: F,
    timeout: Option<Duration>,
    pause_token: &CancelToken,
    cancel_token: &CancelToken,
    pause_notify: Option<&Arc<Notify>>,
    cancel_notify: Option<&Arc<Notify>>,
    extra_abort: Option<&Arc<AtomicBool>>,
) -> StopOrTimeout<T>
where
    F: Future<Output = T>,
{
    let is_stopped = pause_token.load(Ordering::Acquire)
        || cancel_token.load(Ordering::Acquire)
        || extra_abort.is_some_and(|a| a.load(Ordering::Acquire));
    if is_stopped {
        return StopOrTimeout::Stopped;
    }
    tokio::pin!(fut);
    let stop_fut = wait_for_stop_signal(
        pause_token,
        cancel_token,
        pause_notify,
        cancel_notify,
        extra_abort,
    );
    tokio::pin!(stop_fut);

    match timeout {
        Some(dur) => {
            let sleep_fut = tokio::time::sleep(dur);
            tokio::pin!(sleep_fut);
            tokio::select! {
                biased;
                _ = &mut stop_fut => StopOrTimeout::Stopped,
                res = &mut fut => StopOrTimeout::Ready(res),
                _ = &mut sleep_fut => StopOrTimeout::TimedOut,
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = &mut stop_fut => StopOrTimeout::Stopped,
                res = &mut fut => StopOrTimeout::Ready(res),
            }
        }
    }
}

pub(crate) async fn sleep_interruptible_notify(
    dur: Duration,
    pause_token: &CancelToken,
    cancel_token: &CancelToken,
    pause_notify: Option<&Arc<Notify>>,
    cancel_notify: Option<&Arc<Notify>>,
    extra_abort: Option<&Arc<AtomicBool>>,
) {
    let _ = wait_or_cancel(
        tokio::time::sleep(dur),
        None,
        pause_token,
        cancel_token,
        pause_notify,
        cancel_notify,
        extra_abort,
    )
    .await;
}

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
    pub saved_downloaded_bytes: u64,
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
    pub pause_notify: Option<Arc<Notify>>,
    pub cancel_notify: Option<Arc<Notify>>,
    pub on_progress: Option<ProgressCallback>,
    pub on_metadata: Option<MetadataCallback>,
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
            saved_downloaded_bytes: 0,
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
            pause_notify: None,
            cancel_notify: None,
            on_progress: None,
            on_metadata: None,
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

pub(crate) fn emit_http_metadata_cb(cb: &Option<MetadataCallback>, st: &SharedTransferState) {
    if let Some(cb) = cb {
        cb(MetadataUpdate {
            filename: (!st.filename.is_empty()).then(|| st.filename.clone()),
            final_url: (!st.final_url.is_empty()).then(|| st.final_url.clone()),
            total_bytes: (st.total_bytes > 0).then_some(st.total_bytes),
            supports_range: Some(st.supports_range),
            etag: Some(st.etag.clone()),
            last_modified: Some(st.last_modified.clone()),
        });
    }
}

pub(crate) fn emit_http_metadata(opts: &HttpDownloadOptions, st: &SharedTransferState) {
    emit_http_metadata_cb(&opts.on_metadata, st);
}

pub(crate) struct SharedTransferState {
    pub(crate) filename: String,
    pub(crate) part_path: PathBuf,
    pub(crate) final_url: String,
    pub(crate) total_bytes: u64,
    pub(crate) downloaded_bytes: u64,
    pub(crate) supports_range: bool,
    pub(crate) etag: String,
    pub(crate) last_modified: String,
    pub(crate) chunks: Vec<ChunkState>,
    pub(crate) password_protected: bool,
    pub(crate) used_multi_chunk: bool,
    pub(crate) used_stream_first_split: bool,
    pub(crate) verdict_sent: bool,
    pub(crate) target_slot_guard: Option<ReservedTargetGuard>,
}

// ── Shared Helper Functions ────────────────────────────────────────────────────────────────

pub(crate) fn url_host(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .unwrap_or_default()
}

/// Return `true` when two non-empty HTTP `Last-Modified` header values disagree.
/// Compares parsed RFC 7231/9110 HTTP dates via `httpdate::parse_http_date`, falling back
/// to trimmed string comparison if either value is not a valid HTTP date.
pub(crate) fn http_last_modified_mismatch(expected: &str, actual: &str) -> bool {
    let exp = expected.trim();
    let act = actual.trim();
    if exp.is_empty() || act.is_empty() {
        return false;
    }
    match (
        httpdate::parse_http_date(exp),
        httpdate::parse_http_date(act),
    ) {
        (Ok(t1), Ok(t2)) => t1 != t2,
        _ => exp != act,
    }
}

pub(crate) fn extract_user_agent(headers: &HashMap<String, String>) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.clone())
}

pub(crate) fn is_strict_single_conn_host(opts: &HttpDownloadOptions, cur_url: &str) -> bool {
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

pub(crate) fn chunks_valid_for_file(
    chunks: &[ChunkState],
    total_bytes: u64,
    file_size: u64,
) -> bool {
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

pub(crate) fn contiguous_prefix_len(chunks: &[ChunkState]) -> u64 {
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

pub(crate) fn build_request_headers(
    url: &str,
    extra: &HashMap<String, String>,
) -> HashMap<String, String> {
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
pub(crate) fn build_post_redirect_headers(
    orig_url: &str,
    final_url: &str,
    extra_headers: &HashMap<String, String>,
    resolved_cookie_header: &str,
) -> HashMap<String, String> {
    let same_safe_origin = same_normalized_origin(orig_url, final_url);
    let orig_is_https = Url::parse(orig_url)
        .map(|u| u.scheme().eq_ignore_ascii_case("https"))
        .unwrap_or(false);
    let final_is_http = Url::parse(final_url)
        .map(|u| u.scheme().eq_ignore_ascii_case("http"))
        .unwrap_or(false);
    let mut filtered_extra: HashMap<String, String> = extra_headers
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
    // Apply strict-origin-when-cross-origin to any caller-supplied Referer across redirects
    if let Some(ref_val) = filtered_extra
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("referer"))
        .map(|(_, v)| v.clone())
    {
        let ref_is_https = Url::parse(&ref_val)
            .map(|u| u.scheme().eq_ignore_ascii_case("https"))
            .unwrap_or(false);
        if final_is_http && (orig_is_https || ref_is_https) {
            filtered_extra.retain(|k, _| !k.eq_ignore_ascii_case("referer"));
        } else if !same_safe_origin {
            let orig_ref = origin_referer(&ref_val);
            filtered_extra.retain(|k, _| !k.eq_ignore_ascii_case("referer"));
            if !orig_ref.is_empty() {
                filtered_extra.insert("Referer".into(), orig_ref);
            }
        }
    }
    let mut hdrs = build_request_headers(final_url, &filtered_extra);
    // If HTTPS -> HTTP downgrade occurred, ensure we don't leak Referer from HTTPS
    if final_is_http && orig_is_https {
        hdrs.retain(|k, _| !k.eq_ignore_ascii_case("referer"));
    }
    hdrs.retain(|k, _| !k.eq_ignore_ascii_case("cookie"));
    if !resolved_cookie_header.is_empty() {
        hdrs.insert("Cookie".into(), resolved_cookie_header.to_string());
    }
    hdrs
}

pub(crate) fn fire_verdict(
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
    if should_fire && let Some(f) = cb {
        f(ok, reason);
    }
}

pub(crate) fn check_archive_encryption_and_notify(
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

/// Offload head (8 KiB) + tail (64 KiB) archive encryption inspection to Tokio's blocking pool.
pub(crate) async fn check_file_tail_encryption_async(
    file: Arc<File>,
    total_bytes: u64,
    state: &Arc<Mutex<SharedTransferState>>,
    cb: &Option<EncryptionDetectedCallback>,
) {
    if total_bytes < 64 {
        return;
    }
    let read_res = tokio::task::spawn_blocking(move || {
        let hlen = total_bytes.min(8192) as usize;
        let tlen = total_bytes.min(65536) as usize;
        let mut hs = vec![0u8; hlen];
        let mut ts = vec![0u8; tlen];
        match (
            pread_at(&file, 0, &mut hs),
            pread_at(&file, total_bytes.saturating_sub(tlen as u64), &mut ts),
        ) {
            (Ok(hn), Ok(tn)) => {
                hs.truncate(hn);
                ts.truncate(tn);
                Some((hs, ts))
            }
            _ => None,
        }
    })
    .await
    .ok()
    .flatten();

    if let Some((hs, ts)) = read_res {
        check_archive_encryption_and_notify(state, cb, &hs, &ts, total_bytes);
    }
}

pub(crate) async fn read_html_snippet(
    resp: wreq::Response,
    max_bytes: usize,
) -> (String, Option<String>) {
    let status = resp.status().as_u16();
    let enc_chain = parse_content_encoding_chain_lossy(resp.headers());
    let wire_cap = if enc_chain.is_empty() {
        max_bytes
    } else {
        max_bytes.saturating_mul(2).min(64 * 1024)
    };
    let mut buf = Vec::with_capacity(wire_cap.min(4096));
    let mut stream = resp.bytes_stream();
    while let Some(Ok(chunk)) = stream.next().await {
        let take = (wire_cap - buf.len()).min(chunk.len());
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= wire_cap {
            break;
        }
    }
    let decoded = decompress_bytes_bounded_chain(&buf, &enc_chain, max_bytes);
    let html = String::from_utf8_lossy(&decoded).into_owned();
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

/// Double-buffered sequential async file writer for single-stream HTTP and MEGA downloads.
///
/// Keeps up to one `spawn_blocking` `write_all` in flight while the async stream keeps reading
/// TCP packets into the active `wbuf`, rotating a reusable `spare_buf` with zero allocations.
type SeqWriteJoinResult = (File, Vec<u8>, std::io::Result<()>, u64);

pub(crate) struct SequentialWritePipeline {
    fp: Option<File>,
    spare_buf: Vec<u8>,
    in_flight: Option<tokio::task::JoinHandle<SeqWriteJoinResult>>,
    in_flight_bytes: u64,
    failed: bool,
}

impl SequentialWritePipeline {
    pub(crate) fn new(fp: File, mut spare_buf: Vec<u8>) -> Self {
        spare_buf.clear();
        Self {
            fp: Some(fp),
            spare_buf,
            in_flight: None,
            in_flight_bytes: 0,
            failed: false,
        }
    }

    #[inline]
    pub(crate) fn pending_bytes(&self) -> u64 {
        self.in_flight_bytes
    }

    async fn drain_in_flight(&mut self) -> NetResult<u64> {
        let Some(handle) = self.in_flight.take() else {
            return Ok(0);
        };
        let (ret_fp, mut ret_buf, io_res, n) = match handle.await {
            Ok(res) => res,
            Err(e) => {
                self.in_flight_bytes = 0;
                self.failed = true;
                return Err(NetError::Other(format!("Disk write join error: {e}")));
            }
        };
        self.fp = Some(ret_fp);
        ret_buf.clear();
        self.spare_buf = ret_buf;
        self.in_flight_bytes = 0;
        if let Err(io_e) = io_res {
            self.failed = true;
            if is_enospc(&io_e) {
                return Err(NetError::InsufficientDiskSpace(
                    "Disk became full while writing download".into(),
                ));
            }
            return Err(NetError::Other(format!("Disk write failed: {io_e}")));
        }
        Ok(n)
    }

    /// Await any prior in-flight write, dispatch `wbuf` onto `spawn_blocking`, and return the
    /// number of bytes committed by the prior write while immediately handing back an empty `wbuf`.
    #[optimize(speed)]
    pub(crate) async fn submit_and_drain(&mut self, wbuf: &mut Vec<u8>) -> NetResult<u64> {
        if self.failed {
            wbuf.clear();
            return Err(NetError::Other(
                "Sequential write pipeline aborted after prior disk write error".into(),
            ));
        }
        let committed_prev = match self.drain_in_flight().await {
            Ok(n) => n,
            Err(e) => {
                wbuf.clear();
                return Err(e);
            }
        };
        if wbuf.is_empty() {
            return Ok(committed_prev);
        }
        let Some(mut fp) = self.fp.take() else {
            self.failed = true;
            wbuf.clear();
            return Err(NetError::Other("Part file handle unavailable".into()));
        };
        self.spare_buf.clear();
        let mut owned_buf = std::mem::replace(wbuf, std::mem::take(&mut self.spare_buf));
        let n = owned_buf.len() as u64;
        self.in_flight_bytes = n;
        self.in_flight = Some(tokio::task::spawn_blocking(move || {
            let io_res = fp.write_all(&owned_buf);
            owned_buf.clear();
            (fp, owned_buf, io_res, n)
        }));
        Ok(committed_prev)
    }

    /// Await any in-flight write, synchronously write any residual bytes in `wbuf`, and call
    /// `fp.flush()`. Returns total bytes committed across both stages.
    pub(crate) async fn flush_all(&mut self, wbuf: &mut Vec<u8>) -> NetResult<u64> {
        if self.failed {
            wbuf.clear();
            return Ok(0);
        }
        let mut total_committed = match self.drain_in_flight().await {
            Ok(n) => n,
            Err(e) => {
                wbuf.clear();
                return Err(e);
            }
        };
        let Some(mut fp) = self.fp.take() else {
            self.failed = true;
            wbuf.clear();
            return Err(NetError::Other("Part file handle unavailable".into()));
        };
        let mut owned_buf = std::mem::take(wbuf);
        let n = owned_buf.len() as u64;
        let (ret_fp, mut ret_buf, io_res) = match tokio::task::spawn_blocking(move || {
            let r = if !owned_buf.is_empty() {
                fp.write_all(&owned_buf).and_then(|()| fp.flush())
            } else {
                fp.flush()
            };
            owned_buf.clear();
            (fp, owned_buf, r)
        })
        .await
        {
            Ok(res) => res,
            Err(e) => {
                self.failed = true;
                return Err(NetError::Other(format!("Disk write join error: {e}")));
            }
        };
        self.fp = Some(ret_fp);
        ret_buf.clear();
        *wbuf = ret_buf;
        if let Err(io_e) = io_res {
            self.failed = true;
            if is_enospc(&io_e) {
                return Err(NetError::InsufficientDiskSpace(
                    "Disk became full while writing download".into(),
                ));
            }
            return Err(NetError::Other(format!("Disk write failed: {io_e}")));
        }
        total_committed = total_committed.saturating_add(n);
        Ok(total_committed)
    }

    pub(crate) fn into_spare_buf(mut self) -> Vec<u8> {
        self.spare_buf.clear();
        self.spare_buf
    }
}

/// Build or reuse a pooled `wreq::Client` for single-stream HTTP transfers (HTTP/2 enabled).
pub(crate) fn make_pooled_client_for_url(
    url: &str,
    route: &RouteSpec,
    connect_timeout: Duration,
    chrome_tls: bool,
    max_idle: usize,
    user_agent: Option<String>,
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
    cfg.force_http1 = false;
    cfg.user_agent = user_agent;
    get_or_build_http_client(&cfg)
}

/// Build or reuse a shared pooled `wreq::Client` with `force_http1: true`.
///
/// In `wreq 0.16.5`, HTTP/1.1 uses `Reservation::Unique`, so N concurrent requests on a single
/// pooled `force_http1: true` client genuinely open N independent TCP sockets while eliminating
/// per-worker BoringSSL `SSL_CTX`/CA store construction and reusing keep-alive sockets across
/// bisections and retries.
pub(crate) fn make_worker_http1_client(
    url: &str,
    route: &RouteSpec,
    connect_timeout: Duration,
    chrome_tls: bool,
    user_agent: Option<String>,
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
    cfg.pool_max_idle_per_host = MAX_CHUNKS.max(32);
    cfg.force_http1 = true;
    cfg.user_agent = user_agent;
    get_or_build_http_client(&cfg)
}

pub(crate) fn validate_http_target_against_origin(
    origin_url: &str,
    target_url: &str,
) -> NetResult<()> {
    let effective_origin = if origin_url.trim().is_empty() {
        target_url
    } else {
        origin_url
    };
    aether_core::security::validate_http_redirect(effective_origin, target_url)
        .map(|_| ())
        .map_err(|msg| NetError::permanent_http(403, msg))
}

pub(crate) fn validate_refreshed_http_url(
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

pub(crate) fn is_http_fatal_or_policy_error(e: &NetError) -> bool {
    matches!(
        e,
        NetError::QuotaCooldown { .. }
            | NetError::InsufficientDiskSpace(_)
            | NetError::DecompressionBomb(_)
            | NetError::ProxyRequired(_)
            | NetError::PermanentHttp { .. }
            | NetError::HtmlResponse { .. }
            | NetError::ProxyTransport(_)
    )
}

pub(crate) fn merge_stream_flush_error(current: &mut Option<NetError>, flush_err: NetError) {
    if current.is_none() || is_http_fatal_or_policy_error(&flush_err) {
        *current = Some(flush_err);
    }
}

pub(crate) fn take_highest_priority_http_error(errs: &mut Vec<NetError>) -> Option<NetError> {
    for pred in [
        (|e: &NetError| matches!(e, NetError::QuotaCooldown { .. })) as fn(&NetError) -> bool,
        |e: &NetError| matches!(e, NetError::InsufficientDiskSpace(_)),
        |e: &NetError| matches!(e, NetError::DecompressionBomb(_)),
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

pub(crate) fn collect_stream_first_errors(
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

pub(crate) fn resolve_stream_first_fatal_or_stop(
    errs: &mut Vec<NetError>,
    cancel_requested: bool,
    pause_requested: bool,
) -> Option<NetError> {
    if !cancel_requested && let Some(fatal) = take_highest_priority_http_error(errs) {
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

    let (initial_filename, initial_part_path, target_slot_guard) = if resuming {
        (clean_filename, candidate_part, None)
    } else {
        if part_exists
            && let Ok(m) = fs::metadata(win_long_fs_path(&candidate_part))
            && m.len() == 0
        {
            let _ = safe_unlink_async(&candidate_part).await;
        }
        let (uniq, guard) = reserve_unique_target_filename(&opts.save_dir, &clean_filename);
        if uniq != clean_filename
            && let Some(ref cb) = opts.on_metadata
        {
            cb(MetadataUpdate {
                filename: Some(uniq.clone()),
                ..MetadataUpdate::default()
            });
        }
        let tp = opts.save_dir.join(&uniq);
        (uniq, part_path(&tp), Some(guard))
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
        downloaded_bytes: if resuming {
            opts.saved_downloaded_bytes
        } else {
            0
        },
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
        target_slot_guard,
    }));

    let desired_clamped = opts.desired_chunks.clamp(1, MAX_CHUNKS);
    let orig_dom = url_host(&opts.orig_url);
    let cur_dom = url_host(&opts.url);
    let mut eff_chunks = if opts.is_debrid || is_debrid_cdn_url(&opts.url) || desired_clamped <= 1 {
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

    // Cap Mode A initial chunks on small files so we don't fire 32 TCP/TLS handshakes for tiny slices
    if !has_saved_chunks && opts.total_bytes >= CHUNK_THRESHOLD_BYTES && eff_chunks > 1 {
        let min_init_chunk = if opts.total_bytes < 4 * 1024 * 1024 {
            256 * 1024u64
        } else {
            512 * 1024u64
        };
        let size_cap = (opts.total_bytes / min_init_chunk).clamp(1, MAX_CHUNKS as u64) as usize;
        eff_chunks = eff_chunks.min(size_cap);
    }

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
                        let _ = safe_unlink_async(&initial_part_path).await;
                    }
                } else {
                    keep_prefix = 0;
                    let _ = safe_unlink_async(&initial_part_path).await;
                }
            } else {
                let _ = safe_unlink_async(&initial_part_path).await;
            }
        } else {
            keep_prefix = 0;
        }
        {
            let mut st = state.lock();
            st.chunks.clear();
            st.downloaded_bytes = keep_prefix;
        }
        if let Some(ref cb) = opts.on_progress {
            cb(ProgressUpdate {
                downloaded_bytes: keep_prefix,
                total_bytes: opts.total_bytes,
                speed_bps: 0.0,
                eta_seconds: 0,
                chunks: Vec::new(),
            });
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
        tracing::debug!(
            id = %opts.download_id,
            chunks = eff_chunks,
            total = opts.total_bytes,
            "Starting Mode A multi-chunk HTTP transfer"
        );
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
                run_single_stream_http(&opts, &state, url, headers, part_path, supports_range).await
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
            && m.len() == 0
        {
            let _ = safe_unlink_async(&pp).await;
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
    let mut _finalize_guard: Option<ReservedTargetGuard> = None;
    if win_long_fs_path(&final_path).exists() && src_part != final_path {
        let (uniq, guard) = reserve_unique_target_filename(&opts.save_dir, &filename);
        filename = uniq;
        final_path = opts.save_dir.join(&filename);
        state.lock().filename = filename.clone();
        _finalize_guard = Some(guard);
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
    safe_replace_async(&src_part, &final_path)
        .await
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
