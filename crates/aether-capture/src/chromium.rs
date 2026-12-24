// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Persistent Chromium/Edge capture session manager over CDP with hidden-first automation,
//! isolated-world Flow Assistant, strict 0-click CAPTCHA reveal/promotion, Fetch Request/Response
//! pre-intercept with Fileq single-slot contention recovery, and safe browser-stream fallback.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, oneshot, Mutex as AsyncMutex, Notify};
use tracing::{debug, info, warn};
use url::Url;

use aether_core::fs_io::{
    enforce_private_permissions, safe_replace, safe_rmtree, safe_unlink, win_long_fs_path,
};
use aether_core::models::{CaptureActivity, RouteSpec};
use aether_core::platform::{bind_exclusive_loopback, default_download_dir, kill_process_tree};
use aether_core::proxy::LocalSocksHttpRelay;
use aether_core::quotas::host_key_from_url;
use aether_core::security::{normalize_host_dots, sanitize_filename};

use crate::cdp::{
    fetch_cdp_json_version, read_devtools_active_port, wait_devtools_active_port, CdpClient,
    CdpEvent, DEFAULT_ISOLATED_WORLD_NAME,
};
use crate::cookies::{cookie_header_for_url, save_capture_cookies};
use crate::js_assets;
use crate::policy::{
    build_capture_request_headers, build_chromium_launch_args, build_headless_ua_override,
    classify_cdp_response_download, collect_chromium_capture_roots, default_chromium_capture_root,
    format_accept_language, guess_preintercept_filename, is_ad_or_tracker_url,
    is_ad_shortener_url, is_allowed_capture_navigation, is_allowed_subframe_download,
    is_blocked_internal_capture_target, is_direct_binary_extension, is_known_file_host,
    is_preintercept_bypassed, is_preintercept_download_url, is_slot_contention_reason,
    mark_preintercept_bypass, offscreen_window_xy, percent_decode_utf8, pick_capture_browser,
    resolve_chromium_capture_root, sanitize_flow_probe_result, should_keep_browser_stream,
    should_use_hidden_first, validate_capture_target_url, CaptureBrowserKind, CaptureBrowserSpec,
    CdpResponseClassification, FlowProbeState, SanitizedFlowProbe, CDP_BLOCKED_AD_URL_PATTERNS,
    DEFAULT_CAPTURE_USER_AGENT, HUMAN_GATE_BANNER_TEXT,
};
use crate::{CaptureError, CaptureEvent, CaptureResult, PreInterceptVerdict};

const MAX_FLOW_CLICK_STEPS: u32 = 12;
const MAX_POPUP_RETRY_CLICKS: u32 = 3;
const STALL_IDENTICAL_COUNTDOWN_TICKS: u32 = 3;
const STUCK_REVEAL_TICKS: u32 = 7;
const SLOT_RELEASE_WAIT_MS: u64 = 450;

const INTERNAL_BROWSER_URL_PREFIXES: &[&str] = &[
    "chrome://",
    "edge://",
    "devtools://",
    "chrome-extension://",
    "chrome-untrusted://",
    "brave://",
    "vivaldi://",
    "opera://",
];

pub fn is_internal_browser_url(url: &str) -> bool {
    let low = url.trim().to_ascii_lowercase();
    !low.is_empty()
        && INTERNAL_BROWSER_URL_PREFIXES
            .iter()
            .any(|p| low.starts_with(p))
}

/// Extract a string result from CDP `Runtime.evaluate`, returning `None` if an uncaught JS
/// exception (`exceptionDetails`) occurred or `/result/value` is not a string.
fn extract_eval_string_result(res: &Value) -> Option<&str> {
    if res.get("exceptionDetails").is_some() {
        return None;
    }
    res.pointer("/result/value").and_then(|v| v.as_str())
}

/// Only treat a pre-intercept verdict as single-slot contention when Chromium actually holds
/// a confirmed Response-stage download socket open; at Request stage (or unconfirmed Response),
/// Chromium holds no server slot so we must bypass and resume the browser instead of aborting.
fn should_treat_preintercept_as_slot_busy(
    verdict: &PreInterceptVerdict,
    is_response_stage: bool,
    resp_confirmed_dl: bool,
) -> bool {
    match verdict {
        PreInterceptVerdict::SlotContention { .. } => is_response_stage && resp_confirmed_dl,
        PreInterceptVerdict::Rejected { reason } => {
            is_response_stage && resp_confirmed_dl && is_slot_contention_reason(reason)
        }
        PreInterceptVerdict::Claimed => false,
    }
}

/// Configuration for starting a browser capture session.
#[derive(Debug, Clone)]
pub struct CaptureSessionRequest {
    pub url: String,
    pub preferred_browser: String,
    pub save_dir: PathBuf,
    pub hidden_first: bool,
    pub auto_advance: bool,
    pub unwrap_mode: bool,
    pub skip_preintercept: bool,
    pub premium_multi_chunk: bool,
    pub route: RouteSpec,
    pub chromium_proxy_endpoint: Option<(String, String, String)>,
    pub extra_args: Vec<String>,
}

impl CaptureSessionRequest {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            preferred_browser: "auto".into(),
            save_dir: default_download_dir(),
            hidden_first: true,
            auto_advance: true,
            unwrap_mode: false,
            skip_preintercept: false,
            premium_multi_chunk: false,
            route: RouteSpec::direct(),
            chromium_proxy_endpoint: None,
            extra_args: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Profile liveness, crash-state normalization, staging pruning & containment
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn is_proc_stat_zombie(stat_contents: &str) -> bool {
    let Some(rparen) = stat_contents.rfind(')') else {
        return false;
    };
    matches!(
        stat_contents[rparen + 1..].trim_start().as_bytes().first(),
        Some(b'Z' | b'X' | b'x')
    )
}

/// Return true if a live Chromium process currently holds the singleton lock for `profile_dir`.
pub fn is_chromium_profile_live(profile_dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let win_lock = profile_dir.join("lockfile");
        win_lock.exists() && fs::remove_file(win_long_fs_path(&win_lock)).is_err()
    }
    #[cfg(unix)]
    {
        let lock_path = profile_dir.join("SingletonLock");
        let Ok(meta) = fs::symlink_metadata(&lock_path) else {
            return false;
        };
        if !meta.file_type().is_symlink() {
            return false;
        }
        let Ok(target) = fs::read_link(&lock_path) else {
            return false;
        };
        let target_str = target.to_string_lossy();
        let Some(pid_str) = target_str.rsplit('-').next() else {
            return false;
        };
        let Ok(pid) = pid_str.parse::<i32>() else {
            return false;
        };
        if pid <= 0 {
            return false;
        }
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
                && is_proc_stat_zombie(&stat)
            {
                return false;
            }
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = profile_dir;
        false
    }
}

/// Mark Chromium's `Default/Preferences` exit state clean (`exit_type = "Normal"`, `exited_cleanly = true`)
/// so the browser never prompts with the "Restore pages?" crash bubble on relaunch.
pub fn normalize_profile_exit_state(profile_dir: &Path) {
    let prefs_path = profile_dir.join("Default").join("Preferences");
    let Ok(raw) = fs::read_to_string(win_long_fs_path(&prefs_path)) else {
        return;
    };
    let Ok(mut data) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    let Some(prof) = data.get_mut("profile").and_then(|v| v.as_object_mut()) else {
        return;
    };
    let mut changed = false;
    if prof.get("exit_type").and_then(|v| v.as_str()) != Some("Normal")
        && prof.contains_key("exit_type")
    {
        prof.insert("exit_type".into(), Value::String("Normal".into()));
        changed = true;
    }
    if prof.get("exited_cleanly").and_then(|v| v.as_bool()) != Some(true)
        && prof.contains_key("exited_cleanly")
    {
        prof.insert("exited_cleanly".into(), Value::Bool(true));
        changed = true;
    }
    if changed
        && let Ok(serialized) = serde_json::to_string(&data) {
            let tmp_path = prefs_path.with_file_name("Preferences.aether-tmp");
            if fs::write(win_long_fs_path(&tmp_path), serialized).is_ok() {
                let _ = safe_replace(&tmp_path, &prefs_path);
            }
        }
}

/// Delete orphaned staging files older than 1 hour and dead ephemeral `profile-session-*` directories.
pub fn prune_stale_staging_dir(
    staging_dir: &Path,
    active_names: &HashSet<String>,
    live_ephemeral: Option<&Path>,
) {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff = now_secs.saturating_sub(3600);

    if let Ok(entries) = fs::read_dir(staging_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            let base = fname.strip_suffix(".crdownload").unwrap_or(&fname);
            if active_names.contains(&fname) || active_names.contains(base) {
                continue;
            }
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(now_secs);
            if mtime < cutoff {
                let _ = safe_unlink(&p);
            }
        }
    }

    if let Some(root) = staging_dir.parent()
        && let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with("profile-session-") {
                    continue;
                }
                if live_ephemeral.map(|e| e == p).unwrap_or(false) {
                    continue;
                }
                if p.is_dir() && !is_chromium_profile_live(&p) {
                    let _ = safe_rmtree(&p);
                }
            }
        }
}

/// Resolve a staging file path ONLY if it is not a symlink and stays strictly inside one of `allowed_roots`.
pub fn resolve_safe_staging_path(
    file_path_str: &str,
    allowed_roots: &[&Path],
) -> Option<PathBuf> {
    let raw = file_path_str.trim();
    if raw.is_empty() {
        return None;
    }
    let cand = Path::new(raw);
    if let Ok(meta) = fs::symlink_metadata(cand)
        && meta.file_type().is_symlink() {
            return None;
        }
    // Canonicalize existing file or parent dir + filename if file not yet materialized
    let resolved = if cand.exists() {
        fs::canonicalize(cand).ok()?
    } else {
        let parent = cand.parent()?;
        let fname = cand.file_name()?;
        fs::canonicalize(parent).ok()?.join(fname)
    };
    for root in allowed_roots {
        if let Ok(root_res) = fs::canonicalize(root)
            && resolved != root_res && resolved.starts_with(&root_res) {
                return Some(resolved);
            }
    }
    None
}

/// Unlink a staging file (and `.crdownload` sibling) only when strictly contained inside `allowed_roots`.
pub fn unlink_safe_staging_file(part_path: &Path, allowed_roots: &[&Path]) {
    let mut cr = part_path.as_os_str().to_os_string();
    cr.push(".crdownload");
    for cand in [part_path.to_path_buf(), PathBuf::from(cr)] {
        let s = cand.to_string_lossy();
        if let Some(safe) = resolve_safe_staging_path(&s, allowed_roots)
            && safe.exists() {
                let _ = safe_unlink(&safe);
            }
    }
}

fn free_local_port() -> Result<u16, CaptureError> {
    let listener = bind_exclusive_loopback()?;
    Ok(listener.local_addr()?.port())
}

fn should_use_headless_for_hidden(spec: &CaptureBrowserSpec) -> bool {
    if cfg!(windows) {
        return false;
    }
    if spec
        .command
        .first()
        .map(|c| c.to_ascii_lowercase().ends_with(".exe"))
        .unwrap_or(false)
    {
        return false;
    }
    true
}

fn status_host_from_url(url: &str) -> String {
    let Ok(parsed) = Url::parse(url.trim()) else {
        return String::new();
    };
    let h = parsed.host_str().map(normalize_host_dots).unwrap_or_default();
    if let Some(stripped) = h.strip_prefix("www.")
        && !stripped.is_empty() {
            return stripped.to_string();
        }
    h
}

// ---------------------------------------------------------------------------
// Internal Session State
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LiveBrowserDownload {
    guid: String,
    orig_url: String,
    url: String,
    filename: String,
    headers: HashMap<String, String>,
    host_key: String,
    route_id: String,
    part_path: PathBuf,
    total_bytes: u64,
    received_bytes: u64,
    last_bytes: u64,
    last_tick: Instant,
    ewma_bps: f64,
    session_seq: u64,
    cancelled: bool,
    completed: bool,
}

#[derive(Debug, Clone)]
struct SessionContext {
    orig_url: String,
    save_dir: PathBuf,
    route_id: String,
    proxy_url: String,
    auto_advance: bool,
    premium_multi_chunk: bool,
}

impl Default for SessionContext {
    fn default() -> Self {
        Self {
            orig_url: String::new(),
            save_dir: default_download_dir(),
            route_id: "direct".into(),
            proxy_url: String::new(),
            auto_advance: true,
            premium_multi_chunk: false,
        }
    }
}

struct OpenUrlLaunchSpec<'a> {
    my_cancel_gen: u64,
    expected_session_seq: Option<u64>,
    initial_state: &'a str,
    browser_spec: CaptureBrowserSpec,
    capture_root_override: Option<PathBuf>,
    navigate_url_override: Option<String>,
}

/// Choose the safe URL to navigate to when promoting a headless session to a visible window.
/// Preserves `current_url` only when it is a valid `http://`/`https://` URL passing
/// `validate_capture_target_url(orig_url, current_url)`; otherwise falls back to `orig_url`
/// (e.g. for `chrome-error://`, `about:blank`, `data:`, `blob:`, or blocked internal SSRF URLs).
fn resolve_headless_resume_url(orig_url: &str, current_url: &str) -> String {
    let cur = current_url.trim();
    if !cur.is_empty() && validate_capture_target_url(orig_url, cur).is_ok() {
        cur.to_string()
    } else {
        orig_url.trim().to_string()
    }
}

struct SessionInner {
    pid: Option<u32>,
    child: Option<std::process::Child>,
    cdp: Option<CdpClient>,
    relay: Option<LocalSocksHttpRelay>,
    event_tx: Option<mpsc::UnboundedSender<CaptureEvent>>,
    user_agent: String,
    browser_short_name: String,
    active_browser_spec: Option<CaptureBrowserSpec>,
    active_request: Option<CaptureSessionRequest>,
    active_capture_root: Option<PathBuf>,
    ephemeral_profile_dir: Option<PathBuf>,
    staging_dir: PathBuf,
    primary_target_id: String,
    primary_session_id: String,
    current_url: String,
    accept_language: String,
    context: SessionContext,
    unwrap_mode: bool,
    skip_preintercept: bool,
    preintercept_claimed: bool,
    allowed_page_targets: HashSet<String>,
    allowed_target_sessions: HashMap<String, String>,
    visited_primary_targets: HashSet<String>,
    configured_targets: HashSet<String>,
    grace_popup_targets: HashMap<String, Instant>,
    unwrap_flag_script_ids: HashMap<String, String>,
    guard_script_ids: HashMap<String, String>,
    recent_requests: HashMap<String, (String, String)>,
    recent_req_headers: HashMap<String, HashMap<String, String>>,
    proxy_auth: (String, String),
    active_proxy_sig: (String, String, String),
    active_upstream_proxy_sig: Option<String>,
    proxy_auth_attempted: HashSet<String>,
    browser_fetch_enabled: bool,
    window_minimized: bool,
    window_hidden: bool,
    headless_mode: bool,
    promoting_headless_seq: Option<u64>,
    in_human_gate: bool,
    human_gate_notified_seq: u64,
    cooldown_notified_seq: u64,
    countdown_stall_revealed_seq: u64,
    stuck_revealed_seq: u64,
    countdown_last_val: Option<u32>,
    countdown_initial_secs: u32,
    countdown_same_ticks: u32,
    flow_step_count: u32,
    popup_retry_count: u32,
    next_poll_interval: Duration,
    in_progress_ticks: u32,
    stuck_ticks: u32,
    blank_ticks: u32,
    last_observed_url: String,
    last_click_at: Option<Instant>,
    last_post_at: Option<Instant>,
    last_popup_blocked_at: Option<Instant>,
    session_seq: u64,
    cancel_gen: u64,
    shut_down: bool,
    live_downloads: HashMap<String, LiveBrowserDownload>,
    last_activity: CaptureActivity,
    flow_stop: Arc<Notify>,
}

impl SessionInner {
    fn new() -> Self {
        Self {
            pid: None,
            child: None,
            cdp: None,
            relay: None,
            event_tx: None,
            user_agent: DEFAULT_CAPTURE_USER_AGENT.into(),
            browser_short_name: "Chrome".into(),
            active_browser_spec: None,
            active_request: None,
            active_capture_root: None,
            ephemeral_profile_dir: None,
            staging_dir: default_chromium_capture_root().join("staging"),
            primary_target_id: String::new(),
            primary_session_id: String::new(),
            current_url: String::new(),
            accept_language: String::new(),
            context: SessionContext::default(),
            unwrap_mode: false,
            skip_preintercept: false,
            preintercept_claimed: false,
            allowed_page_targets: HashSet::new(),
            allowed_target_sessions: HashMap::new(),
            visited_primary_targets: HashSet::new(),
            configured_targets: HashSet::new(),
            grace_popup_targets: HashMap::new(),
            unwrap_flag_script_ids: HashMap::new(),
            guard_script_ids: HashMap::new(),
            recent_requests: HashMap::new(),
            recent_req_headers: HashMap::new(),
            proxy_auth: (String::new(), String::new()),
            active_proxy_sig: (String::new(), String::new(), String::new()),
            active_upstream_proxy_sig: None,
            proxy_auth_attempted: HashSet::new(),
            browser_fetch_enabled: true,
            window_minimized: false,
            window_hidden: false,
            headless_mode: false,
            promoting_headless_seq: None,
            in_human_gate: false,
            human_gate_notified_seq: 0,
            cooldown_notified_seq: 0,
            countdown_stall_revealed_seq: 0,
            stuck_revealed_seq: 0,
            countdown_last_val: None,
            countdown_initial_secs: 0,
            countdown_same_ticks: 0,
            flow_step_count: 0,
            popup_retry_count: 0,
            next_poll_interval: Duration::from_millis(850),
            in_progress_ticks: 0,
            stuck_ticks: 0,
            blank_ticks: 0,
            last_observed_url: String::new(),
            last_click_at: None,
            last_post_at: None,
            last_popup_blocked_at: None,
            session_seq: 0,
            cancel_gen: 0,
            shut_down: false,
            live_downloads: HashMap::new(),
            last_activity: CaptureActivity::default(),
            flow_stop: Arc::new(Notify::new()),
        }
    }

    fn is_running(&self) -> bool {
        self.pid.is_some()
            && self
                .cdp
                .as_ref()
                .map(|c| !c.is_closed())
                .unwrap_or(false)
    }

    fn has_active_stream(&self) -> bool {
        self.live_downloads.values().any(|d| !d.cancelled)
    }

    fn is_subframe(&self, frame_id: &str) -> bool {
        !frame_id.is_empty()
            && !self.primary_target_id.is_empty()
            && frame_id != self.primary_target_id
            && !self.allowed_page_targets.contains(frame_id)
    }

    fn emit(&self, ev: CaptureEvent) {
        if let Some(ref tx) = self.event_tx {
            let _ = tx.send(ev);
        }
    }
}

struct ManagerShared {
    inner: Mutex<SessionInner>,
    launch_lock: AsyncMutex<()>,
}

impl Drop for ManagerShared {
    fn drop(&mut self) {
        let (pid, child, ephemeral) = {
            let mut inner = self.inner.lock();
            inner.shut_down = true;
            inner.flow_stop.notify_waiters();
            (
                inner.pid.take(),
                inner.child.take(),
                inner.ephemeral_profile_dir.take(),
            )
        };
        if let Some(p) = pid {
            kill_process_tree(p);
        }
        if let Some(mut ch) = child {
            let _ = ch.wait();
        }
        if let Some(ep) = ephemeral {
            let _ = safe_rmtree(&ep);
        }
    }
}

/// Manages an active Chromium/Edge CDP capture browser lifecycle with thread-safe controls,
/// isolated-world Flow Assistant automation, and full process-tree teardown on drop.
#[derive(Clone)]
pub struct CaptureSessionManager {
    shared: Arc<ManagerShared>,
}

impl Default for CaptureSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl CaptureSessionManager {
    pub fn new() -> Self {
        Self {
            shared: Arc::new(ManagerShared {
                inner: Mutex::new(SessionInner::new()),
                launch_lock: AsyncMutex::new(()),
            }),
        }
    }

    pub fn is_running(&self) -> bool {
        self.shared.inner.lock().is_running()
    }

    pub fn has_active_stream(&self) -> bool {
        self.shared.inner.lock().has_active_stream()
    }

    pub fn session_seq(&self) -> u64 {
        self.shared.inner.lock().session_seq
    }

    pub fn current_activity(&self) -> CaptureActivity {
        self.shared.inner.lock().last_activity.clone()
    }

    pub fn save_dir(&self) -> PathBuf {
        self.shared.inner.lock().context.save_dir.clone()
    }

    /// Start a capture session and return an unbounded receiver of `CaptureEvent`s.
    pub async fn start_capture(
        &self,
        req: CaptureSessionRequest,
    ) -> Result<mpsc::UnboundedReceiver<CaptureEvent>, CaptureError> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.start_capture_with_channel(req, tx).await?;
        Ok(rx)
    }

    /// Start a capture session delivering events to `event_tx`.
    pub async fn start_capture_with_channel(
        &self,
        req: CaptureSessionRequest,
        event_tx: mpsc::UnboundedSender<CaptureEvent>,
    ) -> Result<(), CaptureError> {
        self.open_url_internal(req, event_tx, None, None, "probing", None)
            .await
    }

    /// Cancel any in-flight capture launch/session, abort live downloads, and bump generation counters.
    pub async fn cancel(&self) -> u64 {
        let (seq, cdp, drained, stage_root) = {
            let mut inner = self.shared.inner.lock();
            inner.cancel_gen += 1;
            inner.session_seq += 1;
            inner.promoting_headless_seq = None;
            inner.flow_stop.notify_waiters();
            let drained: Vec<LiveBrowserDownload> = inner
                .live_downloads
                .drain()
                .map(|(_, mut d)| {
                    d.cancelled = true;
                    d
                })
                .collect();
            inner.emit(CaptureEvent::Cancelled);
            let idle = CaptureActivity::default();
            inner.last_activity = idle.clone();
            inner.emit(CaptureEvent::Activity(idle));
            (
                inner.session_seq,
                inner.cdp.clone(),
                drained,
                inner.staging_dir.clone(),
            )
        };
        for dl in drained {
            if let Some(ref client) = cdp {
                let _ = client.browser_cancel_download(&dl.guid).await;
            }
            unlink_safe_staging_file(&dl.part_path, &[stage_root.as_path()]);
        }
        seq
    }

    /// Explicitly reveal a hidden/headless capture browser window (e.g. "Show Browser" button).
    pub async fn reveal_window(&self) -> bool {
        let (running, is_headless, has_stream, cdp, tid, sid) = {
            let inner = self.shared.inner.lock();
            (
                inner.is_running(),
                inner.headless_mode,
                inner.has_active_stream(),
                inner.cdp.clone(),
                inner.primary_target_id.clone(),
                inner.primary_session_id.clone(),
            )
        };
        if !running {
            return false;
        }
        if is_headless {
            if has_stream {
                return false;
            }
            return self.promote_headless_to_visible("human_gate").await;
        }
        if let Some(client) = cdp {
            let ok = self
                .restore_and_focus_window(&client, &tid, &sid, "human_gate")
                .await;
            if ok {
                self.emit_activity(true, "human_gate", "", 0, 0, Some(true));
            }
            return ok;
        }
        false
    }

    /// Close the capture browser cleanly (preserving active browser streams when `force == false`).
    pub async fn close(&self, force: bool) {
        self.close_internal(force, false, None).await;
    }

    /// Permanently shut down the capture manager and terminate Chromium.
    pub async fn shutdown(&self) {
        {
            let mut inner = self.shared.inner.lock();
            inner.shut_down = true;
            inner.promoting_headless_seq = None;
            inner.flow_stop.notify_waiters();
        }
        self.close_internal(true, false, None).await;
        self.terminate_proc(None).await;
    }

    /// Close Chromium and wipe all capture profiles and staging directories (`0o700` recreated).
    pub async fn clear_session(&self) -> Result<(), CaptureError> {
        self.close_internal(true, true, None).await;
        let act_root = self.shared.inner.lock().active_capture_root.clone();
        let base_root = default_chromium_capture_root();
        for root in collect_chromium_capture_roots(&base_root, act_root.as_deref()) {
            if let Ok(entries) = fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with("profile-") {
                        let _ = safe_rmtree(&entry.path());
                    }
                }
            }
            for sub in ["profile", "staging"] {
                let target = root.join(sub);
                if target.exists() {
                    let _ = safe_rmtree(&target);
                }
                fs::create_dir_all(&target)?;
                enforce_private_permissions(&target, true);
            }
        }
        Ok(())
    }

    /// Run `hidden_probe.js` inside the isolated world of the active primary session (0-click gate check).
    pub async fn run_hidden_probe(&self) -> Result<Option<SanitizedFlowProbe>, CaptureError> {
        let (cdp, sid, cur_url, orig_url) = {
            let inner = self.shared.inner.lock();
            (
                inner.cdp.clone(),
                inner.primary_session_id.clone(),
                inner.current_url.clone(),
                inner.context.orig_url.clone(),
            )
        };
        let Some(client) = cdp else {
            return Ok(None);
        };
        if sid.is_empty() {
            return Ok(None);
        }
        let val = client
            .eval_isolated(
                &sid,
                js_assets::hidden_probe_js(),
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await?;
        let raw_str = extract_eval_string_result(&val).unwrap_or("");
        if raw_str.is_empty() {
            return Ok(None);
        }
        let Ok(parsed) = serde_json::from_str::<Value>(raw_str) else {
            return Ok(None);
        };
        let trusted_url = if cur_url.is_empty() { &orig_url } else { &cur_url };
        let hk = host_key_from_url(&orig_url);
        Ok(sanitize_flow_probe_result(&parsed, trusted_url, &hk))
    }

    // -----------------------------------------------------------------------
    // Core Launch & Navigation Lifecycle
    // -----------------------------------------------------------------------

    async fn open_url_internal(
        &self,
        mut req: CaptureSessionRequest,
        event_tx: mpsc::UnboundedSender<CaptureEvent>,
        expected_session_seq: Option<u64>,
        expected_cancel_gen: Option<u64>,
        initial_state: &str,
        navigate_url_override: Option<String>,
    ) -> Result<(), CaptureError> {
        let mut clean = req.url.trim().to_string();
        if !clean.is_empty()
            && !clean.contains("://")
            && !clean.starts_with("about:")
            && !clean.starts_with("data:")
            && !clean.starts_with("blob:")
        {
            clean = format!("https://{clean}");
        }
        validate_capture_target_url(&clean, &clean)?;
        let validated_nav_override = navigate_url_override.and_then(|raw_nav| {
            let trimmed = raw_nav.trim().to_string();
            if !trimmed.is_empty()
                && trimmed != clean
                && validate_capture_target_url(&clean, &trimmed).is_ok()
            {
                Some(trimmed)
            } else {
                None
            }
        });
        req.url = clean;

        let my_cancel_gen = {
            let inner = self.shared.inner.lock();
            if inner.shut_down {
                return Err(CaptureError::ShutDown);
            }
            if let Some(exp) = expected_cancel_gen
                && inner.cancel_gen != exp
            {
                return Err(CaptureError::Cancelled);
            }
            inner.cancel_gen
        };

        let browser_spec = pick_capture_browser(&req.preferred_browser)
            .ok_or(CaptureError::NoBrowserAvailable)?;

        self.open_url_with_spec(
            req,
            event_tx,
            OpenUrlLaunchSpec {
                my_cancel_gen,
                expected_session_seq,
                initial_state,
                browser_spec,
                capture_root_override: None,
                navigate_url_override: validated_nav_override,
            },
        )
        .await
    }

    async fn open_url_with_spec(
        &self,
        req: CaptureSessionRequest,
        event_tx: mpsc::UnboundedSender<CaptureEvent>,
        spec: OpenUrlLaunchSpec<'_>,
    ) -> Result<(), CaptureError> {
        let OpenUrlLaunchSpec {
            my_cancel_gen,
            expected_session_seq,
            initial_state,
            browser_spec,
            capture_root_override,
            navigate_url_override,
        } = spec;
        let orig_url = req.url.clone();
        let nav_url = navigate_url_override
            .as_deref()
            .map(|u| resolve_headless_resume_url(&orig_url, u))
            .unwrap_or_else(|| orig_url.clone());

        let eff_hidden = req.hidden_first
            && !req.unwrap_mode
            && req.auto_advance
            && should_use_hidden_first(&orig_url, "");
        let mut want_headless = eff_hidden && should_use_headless_for_hidden(&browser_spec);

        let _launch_guard = self.shared.launch_lock.lock().await;

        {
            let inner = self.shared.inner.lock();
            if inner.shut_down {
                return Err(CaptureError::ShutDown);
            }
            if inner.cancel_gen != my_cancel_gen {
                return Err(CaptureError::Cancelled);
            }
            if let Some(exp_seq) = expected_session_seq
                && inner.session_seq != exp_seq {
                    return Err(CaptureError::Cancelled);
                }
        }

        // Resolve Chromium proxy endpoint (reusing existing live SOCKS5h->HTTP relay if upstream matches)
        let (mut desired_sig, mut pending_relay, desired_upstream_sig) =
            self.resolve_proxy_endpoint(&req).await?;
        let (mut proxy_server_arg, mut auth_user, mut auth_pass) = desired_sig.clone();

        // Check if existing Chromium instance needs restart due to proxy or headless-mode mismatch
        let (need_restart_proxy, need_restart_mode) = {
            let inner = self.shared.inner.lock();
            let running = inner.is_running();
            let active_stream = inner.has_active_stream();
            let proxy_diff = running && inner.active_proxy_sig != desired_sig;
            if proxy_diff && active_stream {
                return Err(CaptureError::ProxyRouteBusy(
                    "active Chromium stream on different proxy route".into(),
                ));
            }
            let mode_diff = running && inner.headless_mode != want_headless;
            if mode_diff && active_stream {
                if !inner.headless_mode && want_headless {
                    want_headless = false;
                } else {
                    return Err(CaptureError::ProxyRouteBusy(
                        "active Chromium stream prevents switching headless visibility mode".into(),
                    ));
                }
            }
            (proxy_diff, running && inner.headless_mode != want_headless)
        };

        if need_restart_proxy || need_restart_mode {
            self.export_cookies_persist().await;
            self.terminate_proc(None).await;
        }

        let bpath = browser_spec.command.first().map(Path::new);
        let root = capture_root_override.unwrap_or_else(|| resolve_chromium_capture_root(bpath));
        let bid_clean: String = browser_spec
            .id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let prof_sub = if !bid_clean.is_empty() && bid_clean != "chrome" {
            format!("profile-{bid_clean}")
        } else {
            "profile".into()
        };
        let profile_dir = root.join(&prof_sub);
        let staging_dir = root.join("staging");
        for d in [&root, &profile_dir, &staging_dir] {
            fs::create_dir_all(d)?;
            enforce_private_permissions(d, true);
        }

        {
            let inner = self.shared.inner.lock();
            let active_names: HashSet<String> = inner
                .live_downloads
                .values()
                .filter_map(|d| d.part_path.file_name().map(|n| n.to_string_lossy().into_owned()))
                .collect();
            prune_stale_staging_dir(
                &staging_dir,
                &active_names,
                inner.ephemeral_profile_dir.as_deref(),
            );
        }

        // Reset per-session state & allocate next monotonic session_seq
        let (cur_seq, flow_stop, stale_tids, live_cdp) = {
            let mut inner = self.shared.inner.lock();
            inner.flow_stop.notify_waiters();
            let flow_stop = Arc::new(Notify::new());
            inner.flow_stop = flow_stop.clone();
            inner.event_tx = Some(event_tx);
            if desired_upstream_sig.is_none() {
                inner.relay = None;
                inner.active_upstream_proxy_sig = None;
            }
            inner.active_capture_root = Some(root.clone());
            inner.staging_dir = staging_dir.clone();
            inner.browser_short_name = browser_spec.short_name.clone();
            inner.active_browser_spec = Some(browser_spec.clone());
            inner.active_request = Some(req.clone());
            inner.context = SessionContext {
                orig_url: orig_url.clone(),
                save_dir: req.save_dir.clone(),
                route_id: if req.route.route_id.is_empty() {
                    "direct".into()
                } else {
                    req.route.route_id.clone()
                },
                proxy_url: req.route.proxy_url.clone().unwrap_or_default(),
                auto_advance: req.auto_advance,
                premium_multi_chunk: req.premium_multi_chunk,
            };
            inner.unwrap_mode = req.unwrap_mode;
            inner.skip_preintercept = req.skip_preintercept;
            inner.preintercept_claimed = false;
            inner.session_seq += 1;
            inner.promoting_headless_seq = None;
            let cur_seq = inner.session_seq;
            inner.in_human_gate = false;
            inner.recent_requests.clear();
            inner.recent_req_headers.clear();
            inner.last_click_at = None;
            inner.last_post_at = None;
            inner.last_popup_blocked_at = None;
            inner.grace_popup_targets.clear();
            inner.current_url = nav_url.clone();
            inner.proxy_auth = (auth_user.clone(), auth_pass.clone());
            inner.proxy_auth_attempted.clear();
            inner.countdown_last_val = None;
            inner.countdown_initial_secs = 0;
            inner.countdown_same_ticks = 0;
            inner.flow_step_count = 0;
            inner.popup_retry_count = 0;
            inner.next_poll_interval = Duration::from_millis(850);
            inner.in_progress_ticks = 0;
            inner.stuck_ticks = 0;
            inner.blank_ticks = 0;
            inner.last_observed_url.clear();
            if eff_hidden {
                inner.window_minimized = false;
                inner.window_hidden = true;
            }

            let primary_tid = inner.primary_target_id.clone();
            let stale_tids: Vec<String> = inner
                .allowed_page_targets
                .union(&inner.visited_primary_targets)
                .filter(|t| !t.is_empty() && **t != primary_tid)
                .cloned()
                .collect();
            inner.allowed_page_targets.clear();
            inner.allowed_target_sessions.clear();
            inner.visited_primary_targets.clear();
            if !primary_tid.is_empty() {
                inner.allowed_page_targets.insert(primary_tid.clone());
                inner.visited_primary_targets.insert(primary_tid);
            }
            for st in &stale_tids {
                inner.configured_targets.remove(st);
            }
            let live_cdp = if inner.is_running() {
                inner.cdp.clone()
            } else {
                None
            };
            (cur_seq, flow_stop, stale_tids, live_cdp)
        };

        if let Some(ref client) = live_cdp {
            for st in &stale_tids {
                let _ = client.target_close_target(st);
            }
            let nav_focus = !eff_hidden && !self.shared.inner.lock().headless_mode;
            if self.navigate_existing(&nav_url, nav_focus).await {
                if eff_hidden && !want_headless {
                    let tid = self.shared.inner.lock().primary_target_id.clone();
                    if !tid.is_empty() {
                        self.hide_window_offscreen(client, &tid).await;
                    }
                } else if !eff_hidden {
                    let mut inner = self.shared.inner.lock();
                    if !inner.headless_mode {
                        inner.window_hidden = false;
                        inner.window_minimized = false;
                    }
                }
                self.emit_activity(true, initial_state, &nav_url, 0, 0, Some(!eff_hidden));
                self.spawn_flow_assistant(cur_seq, flow_stop);
                return Ok(());
            }
            self.terminate_proc(None).await;
        }

        // Clean up any stale/unreaped process state racing `on_ws_disconnect` before spawning Chromium
        self.cleanup_stale_proc_if_any().await;

        // If a restart/cleanup tore down a previously reused relay, spin up a fresh relay now
        if desired_upstream_sig.is_some() && pending_relay.is_none() {
            let (fresh_sig, fresh_relay, _) = match self.resolve_proxy_endpoint(&req).await {
                Ok(triple) => triple,
                Err(err) => {
                    self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                    return Err(err);
                }
            };
            proxy_server_arg = fresh_sig.0.clone();
            auth_user = fresh_sig.1.clone();
            auth_pass = fresh_sig.2.clone();
            desired_sig = fresh_sig;
            pending_relay = fresh_relay;
        }

        {
            let mut inner = self.shared.inner.lock();
            inner.window_minimized = false;
            inner.window_hidden = eff_hidden;
            inner.headless_mode = want_headless;
            inner.proxy_auth = (auth_user.clone(), auth_pass.clone());
            inner.proxy_auth_attempted.clear();
            if desired_upstream_sig.is_none() {
                inner.relay = None;
                inner.active_upstream_proxy_sig = None;
            }
        }
        self.emit_activity(true, initial_state, &nav_url, 0, 0, Some(!eff_hidden));

        // Check SingletonLock / Windows lockfile; normalize Preferences if clean or use ephemeral fallback
        let profile_is_live = if browser_spec.kind == CaptureBrowserKind::Flatpak {
            self.shared.inner.lock().pid.is_some()
        } else {
            is_chromium_profile_live(&profile_dir)
        };
        if !profile_is_live {
            normalize_profile_exit_state(&profile_dir);
            for lock_name in ["SingletonLock", "SingletonSocket", "SingletonCookie", "lockfile"] {
                let lp = profile_dir.join(lock_name);
                if fs::symlink_metadata(&lp).is_ok() {
                    let _ = safe_unlink(&lp);
                }
            }
        }

        let cdp_port = match free_local_port() {
            Ok(port) => port,
            Err(err) => {
                self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                return Err(err);
            }
        };
        let mut ephemeral_dir: Option<PathBuf> = None;
        let launch_profile = if profile_is_live {
            let ep = root.join(format!("profile-session-{cdp_port}"));
            if let Err(err) = fs::create_dir_all(&ep) {
                self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                return Err(err.into());
            }
            enforce_private_permissions(&ep, true);
            ephemeral_dir = Some(ep.clone());
            ep
        } else {
            profile_dir.clone()
        };

        let _ = safe_unlink(&launch_profile.join("DevToolsActivePort"));

        let chrome_args = build_chromium_launch_args(
            &launch_profile,
            cdp_port,
            &proxy_server_arg,
            eff_hidden,
            want_headless,
            None,
            &req.extra_args,
        );

        let (program, full_args) = if browser_spec.kind == CaptureBrowserKind::Flatpak {
            let mut a = vec![
                "run".to_string(),
                format!("--filesystem={}", root.to_string_lossy()),
                browser_spec.flatpak_id.clone(),
            ];
            a.extend(chrome_args);
            ("flatpak".to_string(), a)
        } else {
            let Some(bin) = browser_spec.command.first().cloned() else {
                if let Some(ep) = ephemeral_dir {
                    let _ = safe_rmtree(&ep);
                }
                self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                return Err(CaptureError::NoBrowserAvailable);
            };
            let mut a: Vec<String> = browser_spec.command.iter().skip(1).cloned().collect();
            a.extend(chrome_args);
            (bin, a)
        };

        let (pid, mut child_handle) = match spawn_chromium_process(&program, &full_args, eff_hidden)
        {
            Ok(pair) => pair,
            Err(err) => {
                if let Some(ep) = ephemeral_dir {
                    let _ = safe_rmtree(&ep);
                }
                self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                return Err(err);
            }
        };

        // Install `inner.relay` only after fallible pre-launch setup (`free_local_port`,
        // `create_dir_all`, browser command resolution, process spawn) has succeeded so early `?`
        // returns cleanly drop `pending_relay` instead of leaking a live listener socket.
        if pending_relay.is_some() {
            let mut inner = self.shared.inner.lock();
            inner.relay = pending_relay.take();
            inner.active_upstream_proxy_sig = desired_upstream_sig.clone();
        }

        // Wait up to 10s for /json/version + DevToolsActivePort verification
        let connect_result: Result<(CdpClient, String), CaptureError> = async {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut ver_info = None;
            let mut dt_expected_path = String::new();
            while Instant::now() < deadline {
                {
                    let inner = self.shared.inner.lock();
                    if inner.shut_down {
                        return Err(CaptureError::ShutDown);
                    }
                    if inner.cancel_gen != my_cancel_gen {
                        return Err(CaptureError::Cancelled);
                    }
                }
                if let Some((dt_port, dt_path)) = read_devtools_active_port(&launch_profile) {
                    if dt_port != cdp_port {
                        return Err(CaptureError::CdpProtocol(format!(
                            "CDP port collision detected ({dt_port} != {cdp_port})"
                        )));
                    }
                    dt_expected_path = dt_path;
                }
                if let Ok(v) = fetch_cdp_json_version(cdp_port, Duration::from_millis(500)).await
                    && !v.web_socket_debugger_url.is_empty() {
                        ver_info = Some(v);
                        break;
                    }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let ver = ver_info.ok_or_else(|| {
                CaptureError::CdpTimeout("Chromium DevTools /json/version".into())
            })?;

            let is_real_local = browser_spec.kind != CaptureBrowserKind::Flatpak
                && !program.contains("/snap/")
                && !root.to_string_lossy().contains("/snap/")
                && !root.to_string_lossy().ends_with("AetherDL-capture");
            if dt_expected_path.is_empty() {
                dt_expected_path = wait_devtools_active_port(
                    &launch_profile,
                    cdp_port,
                    is_real_local,
                    if is_real_local {
                        Duration::from_secs(1)
                    } else {
                        Duration::ZERO
                    },
                )
                .await?;
            }
            let cdp = CdpClient::connect_with_path(
                &ver.web_socket_debugger_url,
                Some(cdp_port),
                &dt_expected_path,
                Duration::from_secs(5),
            )
            .await?;
            let clean_ua = if ver.user_agent.is_empty() {
                DEFAULT_CAPTURE_USER_AGENT.to_string()
            } else {
                ver.user_agent.replace("HeadlessChrome/", "Chrome/")
            };
            Ok((cdp, clean_ua))
        }
        .await;

        let (cdp, clean_ua) = match connect_result {
            Ok(pair) => pair,
            Err(err) => {
                {
                    let mut inner = self.shared.inner.lock();
                    inner.relay = None;
                    inner.active_upstream_proxy_sig = None;
                }
                let child = child_handle.take();
                tokio::task::spawn_blocking(move || {
                    kill_process_tree(pid);
                    if let Some(mut ch) = child {
                        let _ = ch.wait();
                    }
                })
                .await
                .ok();
                if let Some(ep) = ephemeral_dir {
                    let _ = safe_rmtree(&ep);
                }
                self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                return Err(err);
            }
        };

        let cancelled_after_connect = {
            let mut inner = self.shared.inner.lock();
            inner.pid = Some(pid);
            inner.child = child_handle;
            inner.cdp = Some(cdp.clone());
            inner.ephemeral_profile_dir = ephemeral_dir;
            inner.user_agent = clean_ua;
            inner.active_proxy_sig = desired_sig;
            inner.active_upstream_proxy_sig = desired_upstream_sig;
            inner.shut_down || inner.cancel_gen != my_cancel_gen
        };
        if cancelled_after_connect {
            self.terminate_proc(Some(&cdp)).await;
            return Err(CaptureError::Cancelled);
        }

        // Start CDP event pump before enabling domains so no event is lost
        let event_rx = cdp.subscribe();
        self.spawn_cdp_event_pump(cdp.clone(), event_rx);

        // Configure browser-level download & fetch interception
        let init_res: Result<(), CaptureError> = async {
            cdp.browser_set_download_behavior(&staging_dir).await?;
            let handle_auth = !auth_user.is_empty() || !auth_pass.is_empty();
            match cdp.fetch_enable(handle_auth, None).await {
                Ok(_) => self.shared.inner.lock().browser_fetch_enabled = true,
                Err(_) => self.shared.inner.lock().browser_fetch_enabled = false,
            }

            let mut page_targets = Vec::new();
            for attempt in 0..8 {
                let targets = cdp.target_get_targets().await?;
                page_targets = targets
                    .into_iter()
                    .filter(|t| {
                        t.get("type").and_then(|v| v.as_str()) == Some("page")
                            && !is_internal_browser_url(
                                t.get("url").and_then(|v| v.as_str()).unwrap_or(""),
                            )
                    })
                    .collect();
                if !page_targets.is_empty() || attempt >= 7 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }

            let chosen_tid = page_targets
                .iter()
                .find(|t| {
                    t.get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase()
                        .starts_with("about:blank")
                })
                .or_else(|| page_targets.first())
                .and_then(|t| t.get("targetId").and_then(|v| v.as_str()))
                .unwrap_or("")
                .to_string();

            if !chosen_tid.is_empty() {
                self.bind_primary_target(&chosen_tid).await;
            }
            cdp.target_set_discover_targets(true).await?;

            if !self.navigate_existing(&nav_url, !eff_hidden).await {
                let new_tid = cdp.target_create_target("about:blank").await?;
                self.bind_primary_target(&new_tid).await;
                if eff_hidden {
                    self.hide_window_offscreen(&cdp, &new_tid).await;
                }
                let sid = self.shared.inner.lock().primary_session_id.clone();
                if !sid.is_empty() {
                    cdp.page_navigate(&nav_url, &sid).await?;
                }
            }
            Ok(())
        }
        .await;

        if let Err(err) = init_res {
            self.terminate_proc(Some(&cdp)).await;
            return Err(err);
        }

        if self.shared.inner.lock().cancel_gen != my_cancel_gen {
            self.terminate_proc(Some(&cdp)).await;
            return Err(CaptureError::Cancelled);
        }

        self.spawn_flow_assistant(cur_seq, flow_stop);
        Ok(())
    }

    async fn cleanup_stale_proc_if_any(&self) {
        let has_stale = {
            let inner = self.shared.inner.lock();
            inner.pid.is_some()
                || inner.child.is_some()
                || inner.cdp.is_some()
                || inner.ephemeral_profile_dir.is_some()
                || inner.relay.is_some()
        };
        if has_stale {
            self.terminate_proc(None).await;
        }
    }

    async fn resolve_proxy_endpoint(
        &self,
        req: &CaptureSessionRequest,
    ) -> Result<
        (
            (String, String, String),
            Option<LocalSocksHttpRelay>,
            Option<String>,
        ),
        CaptureError,
    > {
        if let Some((srv, u, p)) = &req.chromium_proxy_endpoint {
            return Ok((split_proxy_url_credentials(srv, u, p), None, None));
        }
        if req.route.is_direct {
            return Ok(((String::new(), String::new(), String::new()), None, None));
        }
        let mut scheme = req.route.scheme.trim().to_ascii_lowercase();
        let mut host = req
            .route
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let mut port = req.route.port;
        let mut username = req.route.username.clone();
        let mut password = req.route.password.clone();
        if (host.is_empty() || port == 0)
            && let Some(raw_proxy) = req
                .route
                .proxy_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && let Ok(parsed) = Url::parse(raw_proxy)
        {
            let parsed_scheme = parsed.scheme().to_ascii_lowercase();
            if matches!(
                parsed_scheme.as_str(),
                "http" | "https" | "socks5" | "socks5h" | "socks" | "socks4" | "socks4a"
            ) {
                if scheme.is_empty() {
                    scheme = parsed_scheme;
                }
                if host.is_empty()
                    && let Some(h) = parsed.host_str()
                {
                    host = h.trim_start_matches('[').trim_end_matches(']').to_string();
                }
                if port == 0
                    && let Some(p) = parsed.port_or_known_default()
                {
                    port = p;
                }
                if username.is_empty() && !parsed.username().is_empty() {
                    username = percent_decode_utf8(parsed.username());
                }
                if password.is_empty()
                    && let Some(pw) = parsed.password()
                {
                    password = percent_decode_utf8(pw);
                }
            }
        }
        if host.is_empty() || port == 0 {
            return Err(CaptureError::Other(
                "Invalid proxy route configured for capture browser (missing host or port); refusing direct fallback".into(),
            ));
        }
        let has_auth = !username.is_empty() || !password.is_empty();
        if matches!(scheme.as_str(), "socks5" | "socks5h" | "socks") && has_auth {
            let upstream_sig = upstream_socks_relay_sig(&host, port, &username, &password);
            let reused_sig = {
                let inner = self.shared.inner.lock();
                if inner.is_running()
                    && inner.relay.is_some()
                    && inner.active_upstream_proxy_sig.as_deref() == Some(upstream_sig.as_str())
                    && !inner.active_proxy_sig.0.is_empty()
                {
                    Some(inner.active_proxy_sig.clone())
                } else {
                    None
                }
            };
            if let Some(existing_sig) = reused_sig {
                return Ok((existing_sig, None, Some(upstream_sig)));
            }
            let relay = LocalSocksHttpRelay::start(host, port, username, password)
                .await
                .map_err(|e| {
                    CaptureError::Other(format!("failed starting SOCKS5 HTTP CONNECT relay: {e}"))
                })?;
            let sig = split_proxy_url_credentials(&relay.proxy_url, "", "");
            return Ok((sig, Some(relay), Some(upstream_sig)));
        }
        let cli_scheme = match scheme.as_str() {
            "socks5" | "socks5h" | "socks" => "socks5",
            "socks4" | "socks4a" => "socks4",
            "https" => "https",
            _ => "http",
        };
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        Ok((
            (
                format!("{cli_scheme}://{host_fmt}:{port}"),
                username,
                password,
            ),
            None,
            None,
        ))
    }

    async fn configure_target_session(&self, cdp: &CdpClient, session_id: &str) {
        if cdp.is_closed() || session_id.is_empty() {
            return;
        }
        let (browser_fetch, handle_auth, headless, ua, need_lang, has_guard) = {
            let inner = self.shared.inner.lock();
            (
                inner.browser_fetch_enabled,
                !inner.proxy_auth.0.is_empty() || !inner.proxy_auth.1.is_empty(),
                inner.headless_mode,
                inner.user_agent.clone(),
                inner.accept_language.is_empty(),
                inner.guard_script_ids.contains_key(session_id),
            )
        };
        if !browser_fetch {
            let _ = cdp.fetch_enable(handle_auth, Some(session_id)).await;
        }
        let _ = cdp.network_enable(session_id).await;
        let _ = cdp
            .network_set_blocked_urls(CDP_BLOCKED_AD_URL_PATTERNS, session_id)
            .await;
        let _ = cdp.page_enable(session_id).await;

        self.apply_unwrap_flag(cdp, session_id).await;

        if !has_guard {
            let guard_js = js_assets::chromium_new_doc_guard_js();
            if let Ok(ident) = cdp
                .page_add_script_to_evaluate_on_new_document(guard_js, session_id)
                .await
            {
                self.shared
                    .inner
                    .lock()
                    .guard_script_ids
                    .insert(session_id.to_string(), ident);
            }
            let _ = cdp
                .runtime_evaluate(guard_js, None, false, session_id, Duration::from_secs(2))
                .await;
        }

        let _ = cdp
            .emulation_set_focus_emulation_enabled(true, session_id)
            .await;

        if need_lang
            && let Ok(res) = cdp
                .eval_isolated(
                    session_id,
                    "(navigator.languages && navigator.languages.length ? navigator.languages.join(',') : navigator.language) || ''",
                    DEFAULT_ISOLATED_WORLD_NAME,
                    true,
                    Duration::from_secs(1),
                )
                .await
            && let Some(raw_lang) = res.pointer("/result/value").and_then(|v| v.as_str())
            && !raw_lang.trim().is_empty()
        {
            let fmt = format_accept_language(raw_lang);
            if !fmt.is_empty() {
                let mut inner = self.shared.inner.lock();
                if inner.accept_language.is_empty() {
                    inner.accept_language = fmt;
                }
            }
        }

        if headless {
            let (clean_ua, ua_meta) = build_headless_ua_override(&ua);
            let _ = cdp
                .emulation_set_user_agent_override(&clean_ua, Some(ua_meta), session_id)
                .await;
        }
    }

    async fn apply_unwrap_flag(&self, cdp: &CdpClient, session_id: &str) {
        if cdp.is_closed() || session_id.is_empty() {
            return;
        }
        let (flag, prev_ident, prev_guard) = {
            let mut inner = self.shared.inner.lock();
            (
                inner.unwrap_mode,
                inner.unwrap_flag_script_ids.remove(session_id),
                inner.guard_script_ids.remove(session_id),
            )
        };
        let src = format!(
            "window.__aetherUnwrapMode = {};",
            if flag { "true" } else { "false" }
        );
        for ident in [prev_ident, prev_guard.clone()].into_iter().flatten() {
            let _ = cdp
                .page_remove_script_to_evaluate_on_new_document(&ident, session_id)
                .await;
        }
        if let Ok(ident) = cdp
            .page_add_script_to_evaluate_on_new_document(&src, session_id)
            .await
        {
            self.shared
                .inner
                .lock()
                .unwrap_flag_script_ids
                .insert(session_id.to_string(), ident);
        }
        if prev_guard.is_some()
            && let Ok(gid) = cdp
                .page_add_script_to_evaluate_on_new_document(
                    js_assets::chromium_new_doc_guard_js(),
                    session_id,
                )
                .await
            {
                self.shared
                    .inner
                    .lock()
                    .guard_script_ids
                    .insert(session_id.to_string(), gid);
            }
        let _ = cdp
            .runtime_evaluate(&src, None, false, session_id, Duration::from_millis(1500))
            .await;
    }

    async fn bind_primary_target(&self, target_id: &str) {
        let cdp = self.shared.inner.lock().cdp.clone();
        let Some(client) = cdp else { return };
        if target_id.is_empty() {
            return;
        }
        match client.target_attach_to_target(target_id).await {
            Ok(sid) => {
                {
                    let mut inner = self.shared.inner.lock();
                    inner.primary_target_id = target_id.to_string();
                    inner.primary_session_id = sid.clone();
                    inner.allowed_page_targets.insert(target_id.to_string());
                    inner.visited_primary_targets.insert(target_id.to_string());
                    inner.configured_targets.insert(target_id.to_string());
                }
                self.configure_target_session(&client, &sid).await;
            }
            Err(_) => {
                let mut inner = self.shared.inner.lock();
                inner.primary_target_id = target_id.to_string();
                inner.allowed_page_targets.insert(target_id.to_string());
                inner.visited_primary_targets.insert(target_id.to_string());
            }
        }
    }

    async fn bind_allowed_target(&self, target_id: &str) {
        let cdp = self.shared.inner.lock().cdp.clone();
        let Some(client) = cdp else { return };
        match client.target_attach_to_target(target_id).await {
            Ok(sid) => {
                let (still_allowed, should_hide) = {
                    let mut inner = self.shared.inner.lock();
                    let in_allowed = inner.allowed_page_targets.contains(target_id);
                    let in_grace = inner.grace_popup_targets.contains_key(target_id);
                    if in_allowed {
                        inner
                            .allowed_target_sessions
                            .insert(target_id.to_string(), sid.clone());
                    }
                    (in_allowed || in_grace, inner.window_hidden)
                };
                if !still_allowed {
                    return;
                }
                self.configure_target_session(&client, &sid).await;
                if should_hide {
                    self.hide_window_offscreen(&client, target_id).await;
                }
            }
            Err(_) => {
                let mut inner = self.shared.inner.lock();
                inner.configured_targets.remove(target_id);
                inner.allowed_target_sessions.remove(target_id);
            }
        }
    }

    async fn navigate_existing(&self, url: &str, focus: bool) -> bool {
        let (cdp, mut sid, mut tid) = {
            let inner = self.shared.inner.lock();
            (
                inner.cdp.clone(),
                inner.primary_session_id.clone(),
                inner.primary_target_id.clone(),
            )
        };
        let Some(client) = cdp else { return false };
        if client.is_closed() {
            return false;
        }
        if sid.is_empty() && !tid.is_empty() {
            self.bind_primary_target(&tid).await;
            sid = self.shared.inner.lock().primary_session_id.clone();
        }
        if !sid.is_empty() {
            self.apply_unwrap_flag(&client, &sid).await;
            client.clear_isolated_world_cache(Some(&sid));
            if client.page_navigate(url, &sid).await.is_ok() {
                if focus {
                    self.restore_and_focus_window(&client, &tid, &sid, "probing")
                        .await;
                } else {
                    self.hide_window_offscreen(&client, &tid).await;
                }
                return true;
            }
            let mut inner = self.shared.inner.lock();
            inner.primary_session_id.clear();
            inner.primary_target_id.clear();
            tid.clear();
        }
        if let Ok(new_tid) = client.target_create_target("about:blank").await {
            self.bind_primary_target(&new_tid).await;
            if !tid.is_empty() && tid != new_tid {
                let _ = client.target_close_target(&tid);
            }
            let new_sid = self.shared.inner.lock().primary_session_id.clone();
            if focus {
                self.restore_and_focus_window(&client, &new_tid, &new_sid, "probing")
                    .await;
            } else {
                self.hide_window_offscreen(&client, &new_tid).await;
            }
            if !new_sid.is_empty() {
                return client.page_navigate(url, &new_sid).await.is_ok();
            }
        }
        false
    }

    // -----------------------------------------------------------------------
    // Window visibility, offscreen hide & Linux headless -> visible promotion
    // -----------------------------------------------------------------------

    async fn hide_window_offscreen(&self, cdp: &CdpClient, target_id: &str) {
        if self.shared.inner.lock().headless_mode || cdp.is_closed() || target_id.is_empty() {
            return;
        }
        if let Ok(info) = cdp.browser_get_window_for_target(target_id).await
            && let Some(wid) = info.get("windowId").and_then(|v| v.as_i64()) {
                let _ = cdp
                    .browser_set_window_bounds(wid, json!({ "windowState": "normal" }))
                    .await;
                let (ox, oy) = offscreen_window_xy();
                let _ = cdp
                    .browser_set_window_bounds(
                        wid,
                        json!({ "left": ox, "top": oy, "width": 1040, "height": 760 }),
                    )
                    .await;
                let mut inner = self.shared.inner.lock();
                inner.window_hidden = true;
                inner.window_minimized = false;
            }
    }

    async fn is_window_hidden_or_minimized(&self, cdp: &CdpClient, target_id: &str) -> bool {
        {
            let inner = self.shared.inner.lock();
            if inner.window_minimized || inner.window_hidden || inner.headless_mode {
                return true;
            }
        }
        if cdp.is_closed() || target_id.is_empty() {
            return false;
        }
        if let Ok(info) = cdp.browser_get_window_for_target(target_id).await
            && let Some(bounds) = info.get("bounds").and_then(|v| v.as_object()) {
                let st = bounds
                    .get("windowState")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if st == "minimized" || st == "hidden" {
                    return true;
                }
                let (ox, oy) = offscreen_window_xy();
                let left = bounds.get("left").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                let top = bounds.get("top").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                return left < ox + 500 || top < oy + 500;
            }
        false
    }

    async fn restore_target_bounds(
        cdp: &CdpClient,
        tid: &str,
        left: i32,
        top: i32,
        force_reposition: bool,
    ) {
        if let Ok(info) = cdp.browser_get_window_for_target(tid).await
            && let Some(wid) = info.get("windowId").and_then(|v| v.as_i64()) {
                let (ox, oy) = offscreen_window_xy();
                let bounds = info.get("bounds").and_then(|v| v.as_object());
                let cur_left = bounds
                    .and_then(|b| b.get("left"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0) as i32;
                let cur_top = bounds
                    .and_then(|b| b.get("top"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0) as i32;
                let offscreen = cur_left < ox + 500 || cur_top < oy + 500;
                if force_reposition || offscreen {
                    let _ = cdp
                        .browser_set_window_bounds(wid, json!({ "windowState": "normal" }))
                        .await;
                    let _ = cdp
                        .browser_set_window_bounds(
                            wid,
                            json!({ "left": left, "top": top, "width": 1040, "height": 760 }),
                        )
                        .await;
                } else {
                    let _ = cdp
                        .browser_set_window_bounds(wid, json!({ "windowState": "normal" }))
                        .await;
                }
            }
    }

    async fn restore_and_focus_window(
        &self,
        cdp: &CdpClient,
        target_id: &str,
        session_id: &str,
        initial_state: &str,
    ) -> bool {
        if self.shared.inner.lock().headless_mode {
            if !self.has_active_stream() {
                return self.promote_headless_to_visible(initial_state).await;
            }
            return false;
        }
        let (was_hidden, other_tids) = {
            let mut inner = self.shared.inner.lock();
            let was = inner.window_hidden;
            inner.window_hidden = false;
            inner.window_minimized = false;
            let others: Vec<String> = inner
                .allowed_target_sessions
                .keys()
                .filter(|t| !t.is_empty() && t.as_str() != target_id)
                .cloned()
                .collect();
            (was, others)
        };
        if was_hidden {
            for ot in &other_tids {
                Self::restore_target_bounds(cdp, ot, 160, 110, false).await;
            }
        }
        if !target_id.is_empty() {
            Self::restore_target_bounds(cdp, target_id, 140, 90, was_hidden).await;
        }
        if !session_id.is_empty() {
            let _ = cdp.page_bring_to_front(session_id);
        }
        true
    }

    async fn promote_headless_to_visible(&self, initial_state: &str) -> bool {
        struct ClearPromotingGuard {
            shared: Arc<ManagerShared>,
            promote_seq: u64,
        }
        impl Drop for ClearPromotingGuard {
            fn drop(&mut self) {
                let mut inner = self.shared.inner.lock();
                if inner.promoting_headless_seq == Some(self.promote_seq) {
                    inner.promoting_headless_seq = None;
                }
            }
        }

        let (req, nav_override, event_tx, promote_seq, promote_cancel_gen) = {
            let mut inner = self.shared.inner.lock();
            if !inner.headless_mode
                || inner.promoting_headless_seq == Some(inner.session_seq)
                || inner.shut_down
                || inner.has_active_stream()
            {
                return false;
            }
            let Some(mut req) = inner.active_request.clone() else {
                return false;
            };
            let Some(tx) = inner.event_tx.clone() else {
                return false;
            };
            let promote_seq = inner.session_seq;
            inner.promoting_headless_seq = Some(promote_seq);
            inner.flow_stop.notify_waiters();
            let orig_url = if !inner.context.orig_url.trim().is_empty() {
                inner.context.orig_url.clone()
            } else {
                req.url.clone()
            };
            let resume_url = resolve_headless_resume_url(&orig_url, &inner.current_url);
            req.url = orig_url.clone();
            req.hidden_first = false;
            let nav_override = if resume_url != orig_url {
                Some(resume_url)
            } else {
                None
            };
            (req, nav_override, tx, promote_seq, inner.cancel_gen)
        };

        let clear_guard = ClearPromotingGuard {
            shared: self.shared.clone(),
            promote_seq,
        };

        self.export_cookies_persist().await;
        self.close_internal(true, true, Some(promote_seq)).await;

        // Clear promoting_headless_seq right after headless teardown finishes (before
        // invoking open_url_internal); the Drop guard also ensures cleanup on cancellation/panic.
        drop(clear_guard);

        let still_same = {
            let inner = self.shared.inner.lock();
            inner.session_seq == promote_seq
                && inner.cancel_gen == promote_cancel_gen
                && !inner.shut_down
        };
        if !still_same {
            return false;
        }

        let open_res = Box::pin(self.open_url_internal(
            req,
            event_tx,
            Some(promote_seq),
            Some(promote_cancel_gen),
            initial_state,
            nav_override,
        ))
        .await;

        match open_res {
            Ok(()) => true,
            Err(CaptureError::Cancelled | CaptureError::ShutDown) => false,
            Err(_) => {
                self.emit_idle_if_still_active_session(promote_seq, promote_cancel_gen);
                false
            }
        }
    }

    async fn minimize_window(&self, expected_seq: Option<u64>) {
        let (cdp, tid) = {
            let inner = self.shared.inner.lock();
            if inner.headless_mode {
                return;
            }
            if let Some(exp) = expected_seq
                && inner.session_seq != exp {
                    return;
                }
            (inner.cdp.clone(), inner.primary_target_id.clone())
        };
        let Some(client) = cdp else { return };
        if tid.is_empty() || client.is_closed() {
            return;
        }
        if let Ok(info) = client.browser_get_window_for_target(&tid).await
            && let Some(wid) = info.get("windowId").and_then(|v| v.as_i64()) {
                let _ = client
                    .browser_set_window_bounds(wid, json!({ "windowState": "minimized" }))
                    .await;
                let mut inner = self.shared.inner.lock();
                if expected_seq.map(|e| inner.session_seq == e).unwrap_or(true) {
                    inner.window_minimized = true;
                }
            }
    }

    // -----------------------------------------------------------------------
    // Flow Assistant Polling Loop (Isolated World + 0-click Human Gate)
    // -----------------------------------------------------------------------

    fn spawn_flow_assistant(&self, expected_seq: u64, stop: Arc<Notify>) {
        {
            let inner = self.shared.inner.lock();
            if inner.unwrap_mode || !inner.context.auto_advance {
                return;
            }
        }
        let mgr = self.clone();
        tokio::spawn(async move {
            mgr.flow_assistant_loop(expected_seq, stop).await;
        });
    }

    async fn flow_assistant_loop(&self, expected_seq: u64, stop: Arc<Notify>) {
        loop {
            let wait_dur = {
                let mut inner = self.shared.inner.lock();
                let d = inner
                    .next_poll_interval
                    .clamp(Duration::from_millis(450), Duration::from_millis(1500));
                inner.next_poll_interval = Duration::from_millis(1150);
                d
            };
            tokio::select! {
                _ = stop.notified() => return,
                _ = tokio::time::sleep(wait_dur) => {}
            }

            let (cdp, tid, mut sid, extra_sessions, popup_since_click, popup_ts_snap) = {
                let inner = self.shared.inner.lock();
                if inner.shut_down
                    || inner.session_seq != expected_seq
                    || inner.unwrap_mode
                    || inner.preintercept_claimed
                    || inner.flow_step_count >= MAX_FLOW_CLICK_STEPS
                    || inner
                        .live_downloads
                        .values()
                        .any(|d| d.session_seq == expected_seq)
                {
                    return;
                }
                let now = Instant::now();
                let popup_snap = inner.last_popup_blocked_at;
                let since_click = popup_snap
                    .map(|pt| {
                        let after_click = inner
                            .last_click_at
                            .map(|ct| pt + Duration::from_millis(200) >= ct)
                            .unwrap_or(true);
                        after_click && now.saturating_duration_since(pt) <= Duration::from_secs(8)
                    })
                    .unwrap_or(false);
                (
                    inner.cdp.clone(),
                    inner.primary_target_id.clone(),
                    inner.primary_session_id.clone(),
                    inner
                        .allowed_target_sessions
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect::<Vec<_>>(),
                    since_click,
                    popup_snap,
                )
            };

            let Some(client) = cdp else { return };
            if client.is_closed() {
                return;
            }
            if sid.is_empty() && !tid.is_empty() {
                self.bind_primary_target(&tid).await;
                sid = self.shared.inner.lock().primary_session_id.clone();
            }
            if sid.is_empty() && extra_sessions.is_empty() {
                continue;
            }

            let mut probe_expr = String::from("window.__aetherCdpTrustedClick = true;\n");
            if popup_since_click {
                probe_expr.push_str(
                    "try { window.__aetherPopupBlockedAt = Math.max(Number(window.__aetherPopupBlockedAt || 0), Date.now()); } catch (_) {}\n",
                );
            }
            probe_expr.push_str(js_assets::flow_assistant_probe_js());

            let mut raw_val: Option<String> = None;
            let mut eval_sid = sid.clone();
            let mut eval_ok = false;

            if !sid.is_empty() {
                match client
                    .eval_isolated(
                        &sid,
                        &probe_expr,
                        DEFAULT_ISOLATED_WORLD_NAME,
                        true,
                        Duration::from_secs(2),
                    )
                    .await
                {
                    Ok(res) => {
                        if let Some(s) = extract_eval_string_result(&res) {
                            eval_ok = true;
                            if !s.is_empty() {
                                raw_val = Some(s.to_string());
                            }
                        }
                    }
                    Err(_) => {
                        if !tid.is_empty() {
                            self.bind_primary_target(&tid).await;
                        }
                    }
                }
            }

            // Evaluate Step-2 allowed tabs if primary tab is idle/already_clicked
            let primary_state = raw_val
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|v| v.get("state").and_then(|s| s.as_str()).map(str::to_string))
                .unwrap_or_default();

            if !extra_sessions.is_empty()
                && (raw_val.is_none()
                    || matches!(primary_state.as_str(), "idle" | "already_clicked"))
            {
                let visited = self.shared.inner.lock().visited_primary_targets.clone();
                for (sub_tid, sub_sid) in extra_sessions.into_iter().rev() {
                    if sub_sid.is_empty() || sub_sid == sid {
                        continue;
                    }
                    match client
                        .eval_isolated(
                            &sub_sid,
                            &probe_expr,
                            DEFAULT_ISOLATED_WORLD_NAME,
                            true,
                            Duration::from_secs(2),
                        )
                        .await
                    {
                        Ok(sub_res) => {
                            let Some(sv) = extract_eval_string_result(&sub_res) else {
                                continue;
                            };
                            eval_ok = true;
                            let Ok(sub_obj) = serde_json::from_str::<Value>(sv) else {
                                continue;
                            };
                            let sub_state = sub_obj
                                .get("state")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let sub_reason = sub_obj
                                .get("reason")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if sub_reason == "blank_page" {
                                continue;
                            }
                            if matches!(sub_state, "idle" | "already_clicked")
                                && visited.contains(&sub_tid)
                            {
                                continue;
                            }
                            raw_val = Some(sv.to_string());
                            eval_sid = sub_sid.clone();
                            let sub_url = sub_obj
                                .get("url")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let mut inner = self.shared.inner.lock();
                            if inner.session_seq == expected_seq {
                                inner.primary_target_id = sub_tid.clone();
                                inner.primary_session_id = sub_sid;
                                inner.allowed_page_targets.insert(sub_tid.clone());
                                inner.visited_primary_targets.insert(sub_tid);
                                if !sub_url.is_empty()
                                    && validate_capture_target_url(&inner.context.orig_url, sub_url)
                                        .is_ok()
                                {
                                    inner.current_url = sub_url.to_string();
                                }
                            }
                            break;
                        }
                        Err(_) => {
                            self.shared
                                .inner
                                .lock()
                                .allowed_target_sessions
                                .remove(&sub_tid);
                        }
                    }
                }
            }

            if popup_since_click && eval_ok {
                let mut inner = self.shared.inner.lock();
                if inner.last_popup_blocked_at == popup_ts_snap {
                    inner.last_popup_blocked_at = None;
                }
            }

            if let Some(raw_json) = raw_val {
                self.handle_flow_probe_result(&raw_json, expected_seq, &eval_sid, popup_since_click)
                    .await;
            }
        }
    }

    async fn handle_flow_probe_result(
        &self,
        raw_json: &str,
        expected_seq: u64,
        session_id: &str,
        popup_since_click: bool,
    ) {
        let Ok(parsed_val) = serde_json::from_str::<Value>(raw_json) else {
            return;
        };
        let (cdp, tid, sid, trusted_url, orig_url) = {
            let inner = self.shared.inner.lock();
            if inner.session_seq != expected_seq
                || inner.preintercept_claimed
                || inner
                    .live_downloads
                    .values()
                    .any(|d| d.session_seq == expected_seq)
            {
                return;
            }
            (
                inner.cdp.clone(),
                inner.primary_target_id.clone(),
                if session_id.is_empty() {
                    inner.primary_session_id.clone()
                } else {
                    session_id.to_string()
                },
                if inner.current_url.is_empty() {
                    inner.context.orig_url.clone()
                } else {
                    inner.current_url.clone()
                },
                inner.context.orig_url.clone(),
            )
        };

        let trusted_hk = host_key_from_url(&orig_url);
        let Some(probe) = sanitize_flow_probe_result(&parsed_val, &trusted_url, &trusted_hk) else {
            return;
        };

        let was_in_gate = {
            let mut inner = self.shared.inner.lock();
            if inner.session_seq != expected_seq || inner.preintercept_claimed {
                return;
            }
            if !probe.url.is_empty() && probe.url != inner.last_observed_url {
                inner.last_observed_url = probe.url.clone();
                inner.stuck_ticks = 0;
                inner.blank_ticks = 0;
                inner.in_progress_ticks = 0;
            }
            let was = inner.in_human_gate;
            inner.in_human_gate = probe.state == FlowProbeState::HumanGate;
            was
        };

        match probe.state {
            FlowProbeState::CdpClick | FlowProbeState::Clicked => {
                if probe.state == FlowProbeState::CdpClick && !probe.coords_valid {
                    return;
                }
                let (allow_click, hit_cap) = {
                    let mut inner = self.shared.inner.lock();
                    if popup_since_click {
                        inner.popup_retry_count += 1;
                    }
                    let popup_cap_hit = inner.popup_retry_count > MAX_POPUP_RETRY_CLICKS;
                    if popup_cap_hit || inner.flow_step_count >= MAX_FLOW_CLICK_STEPS {
                        inner.flow_stop.notify_waiters();
                        (false, true)
                    } else {
                        inner.countdown_last_val = None;
                        inner.countdown_initial_secs = 0;
                        inner.countdown_same_ticks = 0;
                        inner.in_progress_ticks = 0;
                        inner.stuck_ticks = 0;
                        inner.flow_step_count += 1;
                        inner.last_click_at = Some(Instant::now());
                        inner.next_poll_interval = Duration::from_millis(650);
                        let capped_now = inner.flow_step_count >= MAX_FLOW_CLICK_STEPS;
                        if capped_now {
                            inner.flow_stop.notify_waiters();
                        }
                        (true, capped_now)
                    }
                };
                if allow_click {
                    if probe.state == FlowProbeState::CdpClick
                        && let Some(ref client) = cdp
                            && !sid.is_empty() {
                                client.dispatch_trusted_click(probe.x, probe.y, &sid).await;
                            }
                    if !hit_cap {
                        self.emit_activity(true, "advancing", &probe.url, 0, 0, None);
                        return;
                    }
                }
                // Click/retry cap hit: reveal browser so user can complete remaining step manually
                self.emit_activity(true, "human_gate", &probe.url, 0, 0, Some(true));
                if let Some(ref client) = cdp
                    && self.is_window_hidden_or_minimized(client, &tid).await {
                        self.restore_and_focus_window(client, &tid, &sid, "human_gate")
                            .await;
                    }
            }

            FlowProbeState::HumanGate => {
                // Strict 0-click human-gate policy: reveal/promote browser immediately; NEVER click!
                let (need_notify, need_restore) = {
                    let mut inner = self.shared.inner.lock();
                    inner.countdown_last_val = None;
                    inner.countdown_initial_secs = 0;
                    inner.countdown_same_ticks = 0;
                    inner.in_progress_ticks = 0;
                    inner.stuck_ticks = 0;
                    let notify = inner.human_gate_notified_seq != expected_seq;
                    if notify {
                        inner.human_gate_notified_seq = expected_seq;
                    }
                    let restore =
                        notify || inner.window_hidden || inner.window_minimized || inner.headless_mode;
                    (notify, restore)
                };
                self.emit_activity(
                    true,
                    "human_gate",
                    &probe.url,
                    probe.seconds,
                    probe.seconds,
                    Some(true),
                );
                let mut restored_ok = true;
                if need_restore
                    && let Some(ref client) = cdp {
                        restored_ok = self
                            .restore_and_focus_window(client, &tid, &sid, "human_gate")
                            .await;
                    }
                if need_notify && restored_ok {
                    let host = status_host_from_url(&probe.url);
                    self.shared.inner.lock().emit(CaptureEvent::CaptchaRequired {
                        url: probe.url.clone(),
                        host,
                        message: HUMAN_GATE_BANNER_TEXT.into(),
                    });
                }
            }

            FlowProbeState::Countdown => {
                let (init_secs, should_reveal_stall) = {
                    let mut inner = self.shared.inner.lock();
                    inner.stuck_ticks = 0;
                    inner.in_progress_ticks = 0;
                    if inner.countdown_initial_secs == 0
                        || probe.seconds > inner.countdown_initial_secs
                    {
                        inner.countdown_initial_secs = probe.seconds;
                    }
                    if inner.countdown_last_val == Some(probe.seconds) {
                        inner.countdown_same_ticks += 1;
                    } else {
                        inner.countdown_last_val = Some(probe.seconds);
                        inner.countdown_same_ticks = 1;
                    }
                    inner.next_poll_interval = if probe.seconds <= 1 && inner.countdown_same_ticks == 1 {
                        Duration::from_millis(650)
                    } else {
                        Duration::from_millis(1050)
                    };
                    let stall = inner.countdown_same_ticks >= STALL_IDENTICAL_COUNTDOWN_TICKS
                        && inner.countdown_stall_revealed_seq != expected_seq;
                    (inner.countdown_initial_secs, stall)
                };
                self.emit_activity(
                    true,
                    "countdown",
                    &probe.url,
                    probe.seconds,
                    init_secs,
                    None,
                );
                if should_reveal_stall
                    && let Some(ref client) = cdp
                        && self.is_window_hidden_or_minimized(client, &tid).await {
                            self.shared.inner.lock().countdown_stall_revealed_seq = expected_seq;
                            self.emit_activity(
                                true,
                                "countdown",
                                &probe.url,
                                probe.seconds,
                                init_secs,
                                Some(true),
                            );
                            self.restore_and_focus_window(client, &tid, &sid, "countdown")
                                .await;
                        }
            }

            FlowProbeState::InProgress => {
                let should_reveal = {
                    let mut inner = self.shared.inner.lock();
                    inner.countdown_last_val = None;
                    inner.countdown_initial_secs = 0;
                    inner.countdown_same_ticks = 0;
                    inner.in_progress_ticks += 1;
                    if inner.in_progress_ticks > 10 {
                        inner.stuck_ticks += 1;
                    } else {
                        inner.stuck_ticks = 0;
                    }
                    inner.stuck_ticks >= STUCK_REVEAL_TICKS
                        && inner.stuck_revealed_seq != expected_seq
                };
                self.emit_activity(true, "probing", &probe.url, 0, 0, None);
                if should_reveal
                    && let Some(ref client) = cdp
                        && self.is_window_hidden_or_minimized(client, &tid).await {
                            self.shared.inner.lock().stuck_revealed_seq = expected_seq;
                            self.emit_activity(true, "probing", &probe.url, 0, 0, Some(true));
                            self.restore_and_focus_window(client, &tid, &sid, "probing")
                                .await;
                        }
            }

            FlowProbeState::Cooldown => {
                let fire = {
                    let mut inner = self.shared.inner.lock();
                    inner.countdown_last_val = None;
                    inner.countdown_initial_secs = 0;
                    inner.countdown_same_ticks = 0;
                    inner.in_progress_ticks = 0;
                    inner.stuck_ticks = 0;
                    if inner.cooldown_notified_seq != expected_seq {
                        inner.cooldown_notified_seq = expected_seq;
                        inner.flow_stop.notify_waiters();
                        true
                    } else {
                        false
                    }
                };
                if fire {
                    let msg = if probe.message.is_empty() {
                        "Host free download cooldown active".into()
                    } else {
                        probe.message
                    };
                    self.shared.inner.lock().emit(CaptureEvent::CooldownDetected {
                        orig_url,
                        current_url: probe.url,
                        host_key: probe.host_key,
                        wait_seconds: probe.wait_seconds,
                        message: msg,
                    });
                }
            }

            FlowProbeState::Idle | FlowProbeState::AlreadyClicked => {
                let (had_transient, should_reveal) = {
                    let mut inner = self.shared.inner.lock();
                    let transient = inner.countdown_last_val.is_some()
                        || inner.countdown_initial_secs > 0
                        || inner.in_progress_ticks > 0
                        || was_in_gate;
                    inner.countdown_last_val = None;
                    inner.countdown_initial_secs = 0;
                    inner.countdown_same_ticks = 0;
                    inner.in_progress_ticks = 0;
                    if probe.reason == "blank_page" {
                        inner.blank_ticks += 1;
                        if inner.blank_ticks > 4 {
                            inner.stuck_ticks += 1;
                        }
                    } else {
                        inner.stuck_ticks += 1;
                    }
                    let rev = inner.stuck_ticks >= STUCK_REVEAL_TICKS
                        && inner.stuck_revealed_seq != expected_seq;
                    (transient, rev)
                };
                if should_reveal {
                    if let Some(ref client) = cdp
                        && self.is_window_hidden_or_minimized(client, &tid).await {
                            self.shared.inner.lock().stuck_revealed_seq = expected_seq;
                            self.emit_activity(true, "probing", &probe.url, 0, 0, Some(true));
                            self.restore_and_focus_window(client, &tid, &sid, "probing")
                                .await;
                        }
                } else if had_transient {
                    self.emit_activity(true, "probing", &probe.url, 0, 0, None);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // CDP Event Pump (Target popunder killer, Fetch pre-intercept, Downloads)
    // -----------------------------------------------------------------------

    fn spawn_cdp_event_pump(&self, cdp: CdpClient, mut rx: broadcast::Receiver<CdpEvent>) {
        let mgr = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    ev = rx.recv() => {
                        match ev {
                            Ok(cdp_ev) => mgr.handle_cdp_event(cdp_ev).await,
                            Err(broadcast::error::RecvError::Lagged(n)) => {
                                debug!(n, "CDP event pump lagged");
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = cdp.wait_disconnected() => break,
                }
            }
            mgr.on_ws_disconnect(&cdp).await;
        });
    }

    async fn on_ws_disconnect(&self, disconnected_cdp: &CdpClient) {
        let (drained, stage_root): (Vec<LiveBrowserDownload>, PathBuf) = {
            let mut inner = self.shared.inner.lock();
            if !inner
                .cdp
                .as_ref()
                .is_some_and(|c| c.same_connection(disconnected_cdp))
            {
                return;
            }
            let incomplete_guids: Vec<String> = inner
                .live_downloads
                .iter()
                .filter(|(_, d)| !d.completed || d.cancelled)
                .map(|(k, _)| k.clone())
                .collect();
            let extracted = incomplete_guids
                .into_iter()
                .filter_map(|g| inner.live_downloads.remove(&g))
                .collect();
            (extracted, inner.staging_dir.clone())
        };
        for dl in drained {
            unlink_safe_staging_file(&dl.part_path, &[stage_root.as_path()]);
            if !dl.cancelled {
                self.shared.inner.lock().emit(CaptureEvent::BrowserStreamFailed {
                    guid: dl.guid,
                    error: "Capture browser window closed before download finished".into(),
                });
            }
        }
        self.terminate_proc(Some(disconnected_cdp)).await;
    }

    async fn kill_popup_target(&self, tid: &str) {
        let (cdp, primary_tid, primary_sid, can_activate) = {
            let mut inner = self.shared.inner.lock();
            inner.allowed_page_targets.remove(tid);
            inner.allowed_target_sessions.remove(tid);
            inner.configured_targets.remove(tid);
            inner.grace_popup_targets.remove(tid);
            inner.last_popup_blocked_at = Some(Instant::now());
            inner.stuck_ticks = 0;
            inner.next_poll_interval = Duration::from_millis(450);
            (
                inner.cdp.clone(),
                inner.primary_target_id.clone(),
                inner.primary_session_id.clone(),
                !(inner.window_hidden || inner.window_minimized || inner.headless_mode),
            )
        };
        let Some(client) = cdp else { return };
        if client.is_closed() {
            return;
        }
        let _ = client.target_close_target(tid);
        if !primary_tid.is_empty() && can_activate {
            let _ = client.target_activate_target(&primary_tid);
        }
        if !primary_sid.is_empty() {
            let c = client.clone();
            let sid = primary_sid;
            tokio::spawn(async move {
                let _ = c
                    .eval_isolated(
                        &sid,
                        "try { window.__aetherPopupBlockedAt = Date.now(); } catch (_) {}",
                        DEFAULT_ISOLATED_WORLD_NAME,
                        false,
                        Duration::from_millis(1200),
                    )
                    .await;
            });
        }
    }

    async fn handle_cdp_event(&self, ev: CdpEvent) {
        match ev.method.as_str() {
            "Target.attachedToTarget" => self.on_target_attached(&ev.params).await,
            "Target.detachedFromTarget" => self.on_target_detached(&ev.params),
            "Target.targetCreated" | "Target.targetInfoChanged" => {
                self.on_target_changed(&ev.params).await;
            }
            "Target.targetDestroyed" => self.on_target_destroyed(&ev.params).await,
            "Fetch.authRequired" => self.on_fetch_auth_required(&ev.params, ev.session_id.as_deref()),
            "Fetch.requestPaused" => {
                self.on_fetch_request_paused(&ev.params, ev.session_id.as_deref())
                    .await;
            }
            "Browser.downloadWillBegin" => self.on_download_will_begin(&ev.params).await,
            "Browser.downloadProgress" => self.on_download_progress(&ev.params).await,
            _ => {}
        }
    }

    async fn on_target_attached(&self, params: &Value) {
        let sid = params
            .get("sessionId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let Some(tinfo) = params.get("targetInfo").and_then(|v| v.as_object()) else {
            return;
        };
        if tinfo.get("type").and_then(|v| v.as_str()) != Some("page") || sid.is_empty() {
            return;
        }
        let tid = tinfo.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
        let turl = tinfo.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if tid.is_empty() || is_internal_browser_url(turl) {
            return;
        }
        let turl_low = turl.trim().to_ascii_lowercase();
        let (kill_it, cfg_cdp, do_cfg, do_hide) = {
            let mut inner = self.shared.inner.lock();
            if tid == inner.primary_target_id {
                inner.primary_session_id = sid.to_string();
                (false, None, false, false)
            } else {
                let orig = inner.context.orig_url.clone();
                let is_unwrap_magnet = inner.unwrap_mode && turl_low.starts_with("magnet:");
                let is_safe_blank =
                    turl_low == "about:blank" || turl_low.starts_with("about:srcdoc");
                let bad = turl_low.starts_with("data:")
                    || turl_low.starts_with("blob:")
                    || turl_low.starts_with("javascript:")
                    || (!is_unwrap_magnet
                        && !is_safe_blank
                        && is_blocked_internal_capture_target(turl, &orig));
                let ok = !bad
                    && (inner.allowed_page_targets.contains(tid)
                        || (!is_ad_or_tracker_url(turl)
                            && (turl_low.is_empty()
                                || is_safe_blank
                                || is_allowed_capture_navigation(turl, &orig)
                                || is_preintercept_download_url(
                                    turl, &orig, "", false, "GET", "", "",
                                )
                                || is_direct_binary_extension(turl))));
                if bad {
                    (true, None, false, false)
                } else if ok {
                    inner.allowed_page_targets.insert(tid.to_string());
                    inner
                        .allowed_target_sessions
                        .insert(tid.to_string(), sid.to_string());
                    let hide = inner.window_hidden;
                    let need_cfg = inner.configured_targets.insert(tid.to_string());
                    let c = if need_cfg || hide {
                        inner.cdp.clone()
                    } else {
                        None
                    };
                    (false, c, need_cfg, hide)
                } else {
                    (false, None, false, false)
                }
            }
        };
        if kill_it {
            self.kill_popup_target(tid).await;
            return;
        }
        if let Some(client) = cfg_cdp {
            let mgr = self.clone();
            let tid_s = tid.to_string();
            let sid_s = sid.to_string();
            tokio::spawn(async move {
                if do_cfg {
                    mgr.configure_target_session(&client, &sid_s).await;
                }
                if do_hide {
                    mgr.hide_window_offscreen(&client, &tid_s).await;
                }
            });
        }
    }

    fn on_target_detached(&self, params: &Value) {
        let sid = params
            .get("sessionId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let tid = params
            .get("targetId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let cdp = {
            let mut inner = self.shared.inner.lock();
            if (!sid.is_empty() && sid == inner.primary_session_id)
                || (!tid.is_empty() && tid == inner.primary_target_id)
            {
                inner.primary_session_id.clear();
            }
            inner
                .allowed_target_sessions
                .retain(|k, v| k != tid && (sid.is_empty() || v != sid));
            inner.cdp.clone()
        };
        if let Some(client) = cdp
            && !sid.is_empty() {
                client.clear_isolated_world_cache(Some(sid));
            }
    }

    async fn on_target_changed(&self, params: &Value) {
        let Some(tinfo) = params.get("targetInfo").and_then(|v| v.as_object()) else {
            return;
        };
        if tinfo.get("type").and_then(|v| v.as_str()) != Some("page") {
            return;
        }
        let tid = tinfo.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
        let turl = tinfo.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if tid.is_empty() || is_internal_browser_url(turl) {
            return;
        }

        let (need_bind, is_primary, orig_url, unwrap) = {
            let mut inner = self.shared.inner.lock();
            let nb = if inner.primary_target_id.is_empty() {
                inner.primary_target_id = tid.to_string();
                true
            } else {
                false
            };
            (
                nb,
                tid == inner.primary_target_id,
                inner.context.orig_url.clone(),
                inner.unwrap_mode,
            )
        };
        if need_bind {
            let mgr = self.clone();
            let tid_s = tid.to_string();
            tokio::spawn(async move {
                mgr.bind_primary_target(&tid_s).await;
            });
        }

        let turl_low = turl.trim().to_ascii_lowercase();
        if !is_primary {
            if !turl_low.is_empty()
                && turl_low != "about:blank"
                && !turl_low.starts_with("about:srcdoc")
            {
                if unwrap && turl_low.starts_with("magnet:") {
                    self.finish_unwrap(turl).await;
                    return;
                }
                if turl_low.starts_with("data:")
                    || turl_low.starts_with("blob:")
                    || turl_low.starts_with("javascript:")
                    || is_blocked_internal_capture_target(turl, &orig_url)
                {
                    self.kill_popup_target(tid).await;
                    return;
                }
                if unwrap
                    && !is_ad_or_tracker_url(turl)
                    && !is_ad_shortener_url(turl)
                    && (is_known_file_host(turl) || is_direct_binary_extension(turl))
                {
                    self.finish_unwrap(turl).await;
                    return;
                }
                let allow_cdn_popup = !is_ad_or_tracker_url(turl)
                    && (is_preintercept_download_url(turl, &orig_url, "", false, "GET", "", "")
                        || is_direct_binary_extension(turl));
                if is_ad_or_tracker_url(turl) {
                    self.kill_popup_target(tid).await;
                } else if !unwrap
                    && !allow_cdn_popup
                    && !is_allowed_capture_navigation(turl, &orig_url)
                {
                    // Short 6s click grace for redirect-to-CDN new tabs, else kill popunder immediately
                    let (in_grace, spawn_reap, need_bind_sub, cur_seq) = {
                        let mut inner = self.shared.inner.lock();
                        let now = Instant::now();
                        let last_act = inner.last_click_at.max(inner.last_post_at);
                        let grace = last_act
                            .map(|t| now.saturating_duration_since(t) <= Duration::from_secs(6))
                            .unwrap_or(false);
                        let already = inner.grace_popup_targets.contains_key(tid);
                        if grace && !already {
                            inner.allowed_page_targets.remove(tid);
                            inner.allowed_target_sessions.remove(tid);
                            inner
                                .grace_popup_targets
                                .insert(tid.to_string(), now + Duration::from_secs(6));
                        }
                        let nb_sub = grace
                            && !inner.browser_fetch_enabled
                            && inner.configured_targets.insert(tid.to_string());
                        (grace, grace && !already, nb_sub, inner.session_seq)
                    };
                    if in_grace {
                        if spawn_reap {
                            let mgr = self.clone();
                            let tid_s = tid.to_string();
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_secs(6)).await;
                                let should_kill = {
                                    let mut inner = mgr.shared.inner.lock();
                                    if inner.shut_down
                                        || inner.session_seq != cur_seq
                                        || inner.preintercept_claimed
                                        || !inner.grace_popup_targets.contains_key(&tid_s)
                                        || inner
                                            .live_downloads
                                            .values()
                                            .any(|d| d.session_seq == cur_seq)
                                    {
                                        inner.grace_popup_targets.remove(&tid_s);
                                        false
                                    } else {
                                        true
                                    }
                                };
                                if should_kill {
                                    mgr.kill_popup_target(&tid_s).await;
                                }
                            });
                        }
                        if need_bind_sub {
                            let mgr = self.clone();
                            let tid_s = tid.to_string();
                            tokio::spawn(async move {
                                mgr.bind_allowed_target(&tid_s).await;
                            });
                        }
                    } else {
                        self.kill_popup_target(tid).await;
                    }
                } else {
                    let need_bind_allowed = {
                        let mut inner = self.shared.inner.lock();
                        inner.allowed_page_targets.insert(tid.to_string());
                        inner.configured_targets.insert(tid.to_string())
                    };
                    if need_bind_allowed {
                        let mgr = self.clone();
                        let tid_s = tid.to_string();
                        tokio::spawn(async move {
                            mgr.bind_allowed_target(&tid_s).await;
                        });
                    }
                }
            } else {
                let need_bind_allowed = {
                    let mut inner = self.shared.inner.lock();
                    inner.allowed_page_targets.insert(tid.to_string());
                    inner.configured_targets.insert(tid.to_string())
                };
                if need_bind_allowed {
                    let mgr = self.clone();
                    let tid_s = tid.to_string();
                    tokio::spawn(async move {
                        mgr.bind_allowed_target(&tid_s).await;
                    });
                }
            }
            return;
        }

        if !turl.is_empty() {
            if validate_capture_target_url(&orig_url, turl).is_ok() {
                self.shared.inner.lock().current_url = turl.to_string();
            }
            if unwrap
                && !turl_low.starts_with("about:")
                && !turl_low.starts_with("data:")
                && !turl_low.starts_with("blob:")
                && (turl_low.starts_with("magnet:")
                    || (!is_ad_or_tracker_url(turl)
                        && !is_blocked_internal_capture_target(turl, &orig_url)
                        && !is_ad_shortener_url(turl)
                        && (is_known_file_host(turl) || is_direct_binary_extension(turl))))
            {
                self.finish_unwrap(turl).await;
            }
        }
    }

    async fn finish_unwrap(&self, final_url: &str) {
        let trimmed = final_url.trim();
        if trimmed.is_empty() {
            return;
        }
        let is_magnet = trimmed
            .as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"magnet:"));
        let seq = {
            let mut inner = self.shared.inner.lock();
            if inner.shut_down {
                return;
            }
            if !is_magnet && is_blocked_internal_capture_target(trimmed, &inner.context.orig_url) {
                return;
            }
            inner.unwrap_mode = false;
            inner.session_seq
        };
        self.export_cookies_persist().await;
        let still_active = {
            let inner = self.shared.inner.lock();
            if !inner.shut_down && inner.session_seq == seq {
                inner.emit(CaptureEvent::UnwrappedUrl {
                    url: final_url.to_string(),
                });
                true
            } else {
                false
            }
        };
        if !still_active {
            return;
        }
        self.emit_activity(false, "idle", "", 0, 0, Some(false));
        self.close_internal(false, true, Some(seq)).await;
    }

    async fn on_target_destroyed(&self, params: &Value) {
        let tid = params
            .get("targetId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let (cdp, evict_sids, should_close, seq) = {
            let mut inner = self.shared.inner.lock();
            inner.allowed_page_targets.remove(tid);
            inner.configured_targets.remove(tid);
            inner.grace_popup_targets.remove(tid);
            let old_sid = inner.allowed_target_sessions.remove(tid);
            let mut evict = Vec::new();
            if let Some(s) = old_sid {
                inner.unwrap_flag_script_ids.remove(&s);
                inner.guard_script_ids.remove(&s);
                evict.push(s);
            }
            let is_primary = !tid.is_empty() && tid == inner.primary_target_id;
            let mut promoted = false;
            if is_primary {
                if !inner.primary_session_id.is_empty() {
                    let ps = inner.primary_session_id.clone();
                    inner.unwrap_flag_script_ids.remove(&ps);
                    inner.guard_script_ids.remove(&ps);
                    evict.push(ps);
                }
                if let Some((pt, ps)) = inner
                    .allowed_target_sessions
                    .iter()
                    .next()
                    .map(|(k, v)| (k.clone(), v.clone()))
                {
                    inner.primary_target_id = pt.clone();
                    inner.primary_session_id = ps;
                    inner.allowed_page_targets.insert(pt.clone());
                    inner.visited_primary_targets.insert(pt);
                    promoted = true;
                } else if let Some(pt) = inner.allowed_page_targets.iter().next().cloned() {
                    inner.primary_target_id = pt.clone();
                    inner.primary_session_id.clear();
                    inner.visited_primary_targets.insert(pt);
                    promoted = true;
                } else {
                    inner.primary_target_id.clear();
                    inner.primary_session_id.clear();
                }
            }
            let close_it = is_primary && !promoted && !inner.has_active_stream();
            (inner.cdp.clone(), evict, close_it, inner.session_seq)
        };
        if let Some(client) = cdp {
            for s in evict_sids {
                client.clear_isolated_world_cache(Some(&s));
            }
        }
        if should_close {
            self.emit_activity(false, "idle", "", 0, 0, Some(false));
            let mgr = self.clone();
            tokio::spawn(async move {
                mgr.close_internal(false, false, Some(seq)).await;
            });
        }
    }

    fn on_fetch_auth_required(&self, params: &Value, fetch_sid: Option<&str>) {
        let req_id = params
            .get("requestId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if req_id.is_empty() {
            return;
        }
        let challenge = params.get("authChallenge");
        let source = challenge
            .and_then(|c| c.get("source"))
            .or_else(|| params.get("source"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let is_proxy = source.eq_ignore_ascii_case("proxy")
            || challenge
                .and_then(|c| c.get("isProxy"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            || params
                .get("isProxy")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

        let (cdp, auth_resp) = {
            let mut inner = self.shared.inner.lock();
            let has_creds = !inner.proxy_auth.0.is_empty() || !inner.proxy_auth.1.is_empty();
            let resp = if !is_proxy {
                json!({ "response": "Default" })
            } else if has_creds && !inner.proxy_auth_attempted.contains(req_id) {
                if inner.proxy_auth_attempted.len() >= 256 {
                    inner.proxy_auth_attempted.clear();
                }
                inner.proxy_auth_attempted.insert(req_id.to_string());
                json!({
                    "response": "ProvideCredentials",
                    "username": inner.proxy_auth.0,
                    "password": inner.proxy_auth.1,
                })
            } else {
                json!({ "response": "CancelAuth" })
            };
            (inner.cdp.clone(), resp)
        };
        if let Some(client) = cdp {
            let _ = client.fetch_continue_with_auth(req_id, auth_resp, fetch_sid);
        }
    }

    async fn on_fetch_request_paused(&self, params: &Value, fetch_sid: Option<&str>) {
        let req_id = params
            .get("requestId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if req_id.is_empty() {
            return;
        }
        let req_obj = params.get("request");
        let url = req_obj
            .and_then(|r| r.get("url"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let http_method = req_obj
            .and_then(|r| r.get("method"))
            .and_then(|v| v.as_str())
            .unwrap_or("GET");
        let res_type = params
            .get("resourceType")
            .and_then(|v| v.as_str())
            .unwrap_or("Document");
        let frame_id = params.get("frameId").and_then(|v| v.as_str()).unwrap_or("");
        let redir_id = params
            .get("redirectedRequestId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let is_redirect = !redir_id.is_empty();
        let has_resp_err = params.get("responseErrorReason").is_some()
            && !params.get("responseErrorReason").unwrap().is_null();
        let resp_status = params
            .get("responseStatusCode")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        let is_response_stage = params.get("responseStatusCode").is_some()
            || params.get("responseHeaders").is_some()
            || has_resp_err;

        // Handle unwrap-mode magnet: navigations BEFORE the SSRF guard rejects non-http(s) schemes
        {
            let (cdp_chk, orig_chk, unwrap_chk) = {
                let inner = self.shared.inner.lock();
                (
                    inner.cdp.clone(),
                    inner.context.orig_url.clone(),
                    inner.unwrap_mode,
                )
            };
            let trimmed_url = url.trim();
            let is_magnet = trimmed_url
                .as_bytes()
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"magnet:"));
            if unwrap_chk && is_magnet && res_type != "Ping" {
                if let Some(client) = cdp_chk {
                    let _ = client.fetch_fail_request(req_id, "Aborted", fetch_sid).await;
                }
                self.finish_unwrap(trimmed_url).await;
                return;
            }
            // Active SSRF guard: abort internal/loopback requests from non-internal capture origins
            let url_low = trimmed_url.to_ascii_lowercase();
            let is_safe_blank = res_type != "Ping"
                && (url_low == "about:blank" || url_low.starts_with("about:srcdoc"));
            if !trimmed_url.is_empty()
                && !is_safe_blank
                && is_blocked_internal_capture_target(trimmed_url, &orig_chk)
            {
                if let Some(client) = cdp_chk {
                    let _ = client.fetch_fail_request(req_id, "Aborted", fetch_sid).await;
                }
                return;
            }
        }

        // Hyperlink audit pings (`resourceType == "Ping"`): SSRF guard above already rejected
        // internal/non-http(s) targets; also block ad/tracker ping beacons, then continue
        // immediately without mutating POST/navigation state or triggering download capture.
        if res_type == "Ping" {
            let cdp = self.shared.inner.lock().cdp.clone();
            if let Some(client) = cdp {
                let trimmed = url.trim();
                if !trimmed.is_empty() && is_ad_or_tracker_url(trimmed) {
                    let _ = client.fetch_fail_request(req_id, "Aborted", fetch_sid).await;
                } else {
                    let _ = client.fetch_continue_request(req_id, fetch_sid);
                }
            }
            return;
        }

        // Fast pass-through for static sub-resources (`resourceType == "Other"`)
        if res_type == "Other" && !is_response_stage
            && let Ok(parsed) = Url::parse(url) {
                let p_low = parsed.path().to_ascii_lowercase();
                if [
                    ".ico",
                    ".png",
                    ".jpg",
                    ".jpeg",
                    ".gif",
                    ".webp",
                    ".svg",
                    ".css",
                    ".js",
                    ".mjs",
                    ".json",
                    ".webmanifest",
                    ".map",
                    ".woff",
                    ".woff2",
                    ".ttf",
                    ".otf",
                ]
                .iter()
                .any(|ext| p_low.ends_with(ext))
                {
                    let cdp = self.shared.inner.lock().cdp.clone();
                    if let Some(client) = cdp {
                        let _ = client.fetch_continue_request(req_id, fetch_sid);
                    }
                    return;
                }
            }

        let mut req_headers = HashMap::new();
        if let Some(hmap) = req_obj
            .and_then(|r| r.get("headers"))
            .and_then(|v| v.as_object())
        {
            for (k, v) in hmap {
                if let Some(sv) = v.as_str() {
                    req_headers.insert(k.clone(), sv.to_string());
                }
            }
        }

        let mut resp_headers = HashMap::new();
        if let Some(harr) = params.get("responseHeaders").and_then(|v| v.as_array()) {
            for entry in harr {
                let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let val = entry.get("value").and_then(|v| v.as_str()).unwrap_or("");
                if !name.is_empty() {
                    resp_headers.insert(name.to_ascii_lowercase(), val.to_string());
                }
            }
        }

        let (
            cdp,
            intercept,
            abort_fetch,
            reap_grace_tid,
            resp_meta,
            snap_ctx,
            snap_cur_url,
            snap_ua,
            snap_seq,
            snap_cancel_gen,
        ) = {
            let mut inner = self.shared.inner.lock();
            if http_method.eq_ignore_ascii_case("POST") {
                inner.last_post_at = Some(Instant::now());
            }
            if !url.is_empty() && !req_headers.is_empty() {
                if inner.recent_req_headers.len() >= 64 {
                    inner.recent_req_headers.clear();
                }
                for (hk, hv) in &req_headers {
                    if hk.eq_ignore_ascii_case("accept-language") && !hv.trim().is_empty() {
                        inner.accept_language = hv.trim().to_string();
                        break;
                    }
                }
                inner
                    .recent_req_headers
                    .insert(url.to_string(), req_headers.clone());
            }
            let (prev_method, prev_url) = if !redir_id.is_empty() {
                inner
                    .recent_requests
                    .get(redir_id)
                    .cloned()
                    .unwrap_or_default()
            } else {
                (String::new(), String::new())
            };
            if inner.recent_requests.len() >= 64 {
                inner.recent_requests.clear();
            }
            inner.recent_requests.insert(
                req_id.to_string(),
                (http_method.to_ascii_uppercase(), url.to_string()),
            );

            let orig_url = inner.context.orig_url.clone();
            let cur_url = if inner.current_url.is_empty() {
                orig_url.clone()
            } else {
                inner.current_url.clone()
            };
            let is_subframe = inner.is_subframe(frame_id);
            let bypassed = inner.skip_preintercept || is_preintercept_bypassed(url);

            let mut abort_f = false;
            let mut reap_tid = String::new();
            let mut rmeta: Option<CdpResponseClassification> = None;

            let do_intercept = if has_resp_err {
                false
            } else if is_response_stage {
                let cls = classify_cdp_response_download(
                    url,
                    resp_status,
                    &resp_headers,
                    http_method,
                    &orig_url,
                );
                let cdisp = resp_headers
                    .get("content-disposition")
                    .map(String::as_str)
                    .unwrap_or("");
                let ctype = resp_headers
                    .get("content-type")
                    .map(String::as_str)
                    .unwrap_or("");
                let sub_ok = !is_subframe
                    || is_allowed_subframe_download(&orig_url, url, cdisp, ctype);
                if cls.is_download
                    && !sub_ok
                    && !inner.unwrap_mode
                    && !inner.grace_popup_targets.contains_key(frame_id)
                {
                    abort_f = true;
                }
                let ok_int = !inner.unwrap_mode
                    && !bypassed
                    && !inner.preintercept_claimed
                    && cls.is_download
                    && sub_ok;
                if !ok_int
                    && !frame_id.is_empty()
                    && inner.grace_popup_targets.contains_key(frame_id)
                    && !matches!(resp_status, 301 | 302 | 303 | 307 | 308)
                    && ctype.to_ascii_lowercase().contains("html")
                {
                    reap_tid = frame_id.to_string();
                }
                rmeta = Some(cls);
                ok_int
            } else {
                let is_pre_dl = is_preintercept_download_url(
                    url,
                    &orig_url,
                    &cur_url,
                    is_redirect,
                    http_method,
                    &prev_method,
                    &prev_url,
                );
                let sub_ok = !is_subframe || is_allowed_subframe_download(&orig_url, url, "", "");
                !inner.unwrap_mode
                    && !bypassed
                    && !inner.preintercept_claimed
                    && is_pre_dl
                    && sub_ok
            };

            if do_intercept {
                inner.preintercept_claimed = true;
                inner.flow_stop.notify_waiters();
            }

            (
                inner.cdp.clone(),
                do_intercept,
                abort_f,
                reap_tid,
                rmeta,
                inner.context.clone(),
                cur_url,
                inner.user_agent.clone(),
                inner.session_seq,
                inner.cancel_gen,
            )
        };

        let Some(client) = cdp else { return };
        if client.is_closed() {
            return;
        }

        if intercept {
            self.emit_activity(true, "streaming", url, 0, 0, None);
            let mgr = self.clone();
            let final_url = url.to_string();
            let req_id_s = req_id.to_string();
            let fsid_s = fetch_sid.map(str::to_string);
            tokio::spawn(async move {
                mgr.handle_preintercept_download(
                    final_url,
                    req_headers,
                    snap_ctx,
                    snap_cur_url,
                    snap_ua,
                    snap_seq,
                    snap_cancel_gen,
                    req_id_s,
                    is_response_stage,
                    resp_meta,
                    fsid_s,
                )
                .await;
            });
        } else {
            if abort_fetch {
                let _ = client.fetch_fail_request(req_id, "Aborted", fetch_sid).await;
            } else if is_response_stage && !has_resp_err {
                if matches!(resp_status, 301 | 302 | 303 | 307 | 308) {
                    let _ = client.fetch_continue_request(req_id, fetch_sid);
                } else {
                    let _ = client.fetch_continue_response(req_id, fetch_sid);
                }
            } else {
                let _ = client.fetch_continue_request(req_id, fetch_sid);
            }
            if !reap_grace_tid.is_empty() {
                self.kill_popup_target(&reap_grace_tid).await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_preintercept_download(
        &self,
        final_url: String,
        req_headers: HashMap<String, String>,
        ctx: SessionContext,
        cur_page_url: String,
        ua: String,
        cur_seq: u64,
        init_cancel_gen: u64,
        request_id: String,
        is_response_stage: bool,
        response_meta: Option<CdpResponseClassification>,
        fetch_sid: Option<String>,
    ) {
        let exported = self.export_cookies_persist().await;
        let cookie_hdr = cookie_header_for_url(&exported, &final_url);
        let orig_url = if ctx.orig_url.is_empty() {
            final_url.clone()
        } else {
            ctx.orig_url.clone()
        };
        let referer = if cur_page_url.is_empty() {
            orig_url.clone()
        } else {
            cur_page_url.clone()
        };
        let fallback_lang = self.shared.inner.lock().accept_language.clone();
        let headers =
            build_capture_request_headers(&req_headers, &ua, &referer, &cookie_hdr, &fallback_lang);

        let resp_clen = response_meta.as_ref().map(|m| m.content_length).unwrap_or(0);
        let resp_range = response_meta
            .as_ref()
            .map(|m| m.supports_range)
            .unwrap_or(false);
        let resp_confirmed_dl = response_meta
            .as_ref()
            .map(|m| m.is_download || m.supports_range || m.content_length > 0 || !m.filename.is_empty())
            .unwrap_or(false);
        let filename = response_meta
            .as_ref()
            .filter(|m| !m.filename.is_empty())
            .map(|m| m.filename.clone())
            .unwrap_or_else(|| guess_preintercept_filename(&final_url, &orig_url));
        let host_key = {
            let k = host_key_from_url(&orig_url);
            if k.is_empty() {
                host_key_from_url(&final_url)
            } else {
                k
            }
        };

        // Strict single-connection host on Response stage: resume browser stream immediately
        if is_response_stage
            && should_keep_browser_stream(&orig_url, &final_url, ctx.premium_multi_chunk)
        {
            let (cdp, same_sess, new_stop) = {
                let mut inner = self.shared.inner.lock();
                let same = !inner.shut_down
                    && inner.cancel_gen == init_cancel_gen
                    && inner.session_seq == cur_seq;
                let mut ns = None;
                if same {
                    inner.preintercept_claimed = false;
                    if !inner.has_active_stream() {
                        let stop = Arc::new(Notify::new());
                        inner.flow_stop = stop.clone();
                        inner.next_poll_interval = Duration::from_millis(1500);
                        ns = Some(stop);
                    }
                }
                (inner.cdp.clone(), same, ns)
            };
            if let Some(client) = cdp {
                if same_sess {
                    let _ = client.fetch_continue_response(&request_id, fetch_sid.as_deref());
                } else {
                    let _ = client
                        .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                        .await;
                }
            }
            if let Some(stop) = new_stop {
                self.emit_activity(true, "probing", &referer, 0, 0, None);
                self.spawn_flow_assistant(cur_seq, stop);
            }
            return;
        }

        // Emit live PreInterceptDownload event with verdict oneshot channel
        let (verdict_tx, verdict_rx) = oneshot::channel::<PreInterceptVerdict>();
        let (aborted_or_failed, cdp_for_abort) = {
            let inner = self.shared.inner.lock();
            if inner.shut_down
                || inner.cancel_gen != init_cancel_gen
                || inner.session_seq != cur_seq
            {
                (true, inner.cdp.clone())
            } else if let Some(ref tx) = inner.event_tx {
                let ok = tx
                    .send(CaptureEvent::PreInterceptDownload {
                        url: final_url.clone(),
                        filename: filename.clone(),
                        referer: referer.clone(),
                        user_agent: headers
                            .get("User-Agent")
                            .cloned()
                            .unwrap_or_else(|| ua.clone()),
                        cookie_header: cookie_hdr.clone(),
                        headers: headers.clone(),
                        host_key: host_key.clone(),
                        route_id: ctx.route_id.clone(),
                        verdict_tx,
                    })
                    .is_ok();
                (!ok, if ok { None } else { inner.cdp.clone() })
            } else {
                (true, inner.cdp.clone())
            }
        };

        if aborted_or_failed {
            if let Some(client) = cdp_for_abort {
                let _ = client
                    .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                    .await;
            }
            return;
        }

        let verdict_timeout = if !ctx.proxy_url.trim().is_empty() {
            Duration::from_secs(14)
        } else {
            Duration::from_secs(10)
        };
        let verdict = match tokio::time::timeout(verdict_timeout, verdict_rx).await {
            Ok(Ok(v)) => v,
            Ok(Err(_)) => PreInterceptVerdict::Claimed, // Receiver dropped without verdict -> assume caller handled or detached
            Err(_) => PreInterceptVerdict::Rejected {
                reason: "timeout".into(),
            },
        };

        // Check cancellation/shutdown/supersession raced the verdict wait
        {
            let (cancelled, cdp) = {
                let inner = self.shared.inner.lock();
                (
                    inner.shut_down
                        || inner.cancel_gen != init_cancel_gen
                        || inner.session_seq != cur_seq,
                    inner.cdp.clone(),
                )
            };
            if cancelled {
                if let Some(client) = cdp {
                    let _ = client
                        .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                        .await;
                }
                return;
            }
        }

        // Fileq single-slot contention recovery
        let slot_busy =
            should_treat_preintercept_as_slot_busy(&verdict, is_response_stage, resp_confirmed_dl);

        if slot_busy {
            info!(url = %final_url, "Single-slot contention detected; aborting Chrome Response and retrying natively after 450ms");
            let cdp = self.shared.inner.lock().cdp.clone();
            if let Some(client) = cdp {
                let _ = client
                    .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                    .await;
            }
            tokio::time::sleep(Duration::from_millis(SLOT_RELEASE_WAIT_MS)).await;
            let effective_ua = headers
                .get("User-Agent")
                .cloned()
                .unwrap_or_else(|| ua.clone());
            let still_ok = {
                let inner = self.shared.inner.lock();
                if !inner.shut_down
                    && inner.cancel_gen == init_cancel_gen
                    && inner.session_seq == cur_seq
                {
                    inner.emit(CaptureEvent::PreInterceptRetry {
                        url: final_url.clone(),
                        filename: filename.clone(),
                        referer: referer.clone(),
                        user_agent: effective_ua.clone(),
                        cookie_header: cookie_hdr.clone(),
                        headers: headers.clone(),
                        host_key: host_key.clone(),
                        route_id: ctx.route_id.clone(),
                    });
                    true
                } else {
                    false
                }
            };
            if !still_ok {
                return;
            }
            self.complete_preintercept(
                cur_seq,
                CaptureResult {
                    orig_url,
                    final_url,
                    filename,
                    referer,
                    user_agent: effective_ua,
                    cookie_header: cookie_hdr,
                    headers,
                    host_key,
                    route_id: ctx.route_id,
                    content_length: resp_clen,
                    supports_range: resp_range,
                    downloaded_file: None,
                },
            )
            .await;
            return;
        }

        if let PreInterceptVerdict::Rejected { reason }
        | PreInterceptVerdict::SlotContention { reason } = verdict
        {
            debug!(url = %final_url, %reason, "Pre-intercept rejected; marking exact-URL bypass & resuming browser");
            mark_preintercept_bypass(&final_url);
            let (cdp, same_sess, new_stop) = {
                let mut inner = self.shared.inner.lock();
                let same = inner.session_seq == cur_seq && !inner.shut_down;
                let ns = if same {
                    inner.preintercept_claimed = false;
                    let stop = Arc::new(Notify::new());
                    inner.flow_stop = stop.clone();
                    Some(stop)
                } else {
                    None
                };
                (inner.cdp.clone(), same, ns)
            };
            if let Some(client) = cdp {
                if same_sess {
                    if is_response_stage {
                        let _ = client.fetch_continue_response(&request_id, fetch_sid.as_deref());
                    } else {
                        let _ = client.fetch_continue_request(&request_id, fetch_sid.as_deref());
                    }
                } else {
                    let _ = client
                        .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                        .await;
                }
            }
            if let Some(stop) = new_stop {
                self.emit_activity(true, "probing", &orig_url, 0, 0, None);
                self.spawn_flow_assistant(cur_seq, stop);
            }
            return;
        }

        // PreInterceptVerdict::Claimed
        let cdp = self.shared.inner.lock().cdp.clone();
        if let Some(client) = cdp {
            let _ = client
                .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                .await;
        }
        let effective_ua = headers
            .get("User-Agent")
            .cloned()
            .unwrap_or_else(|| ua.clone());
        self.complete_preintercept(
            cur_seq,
            CaptureResult {
                orig_url,
                final_url,
                filename,
                referer,
                user_agent: effective_ua,
                cookie_header: cookie_hdr,
                headers,
                host_key,
                route_id: ctx.route_id,
                content_length: resp_clen,
                supports_range: resp_range,
                downloaded_file: None,
            },
        )
        .await;
    }

    async fn complete_preintercept(&self, cur_seq: u64, result: CaptureResult) {
        let (same_session, has_other_stream) = {
            let mut inner = self.shared.inner.lock();
            let same = !inner.shut_down && inner.session_seq == cur_seq;
            if !same {
                return;
            }
            inner.emit(CaptureEvent::Completed(result));
            let other = inner.has_active_stream();
            if other {
                inner.preintercept_claimed = false;
            }
            (same, other)
        };
        if same_session {
            self.emit_activity(false, "idle", "", 0, 0, Some(false));
        }
        if has_other_stream {
            if same_session {
                self.minimize_window(Some(cur_seq)).await;
            }
        } else {
            let mgr = self.clone();
            tokio::spawn(async move {
                mgr.close_internal(false, true, Some(cur_seq)).await;
            });
        }
    }

    // -----------------------------------------------------------------------
    // Browser.downloadWillBegin / Browser.downloadProgress Fallback
    // -----------------------------------------------------------------------

    async fn on_download_will_begin(&self, params: &Value) {
        let guid = params.get("guid").and_then(|v| v.as_str()).unwrap_or("");
        let dl_url = params.get("url").and_then(|v| v.as_str()).unwrap_or("");
        let frame_id = params.get("frameId").and_then(|v| v.as_str()).unwrap_or("");
        let sugg = params
            .get("suggestedFilename")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if guid.is_empty() || dl_url.is_empty() {
            return;
        }

        let (orig_chk, is_subframe, cdp_for_cancel, snap_seq, snap_cancel_gen) = {
            let inner = self.shared.inner.lock();
            (
                inner.context.orig_url.clone(),
                inner.is_subframe(frame_id),
                inner.cdp.clone(),
                inner.session_seq,
                inner.cancel_gen,
            )
        };
        let subframe_blocked =
            is_subframe && !is_allowed_subframe_download(&orig_chk, dl_url, "", "");
        if is_ad_or_tracker_url(dl_url)
            || is_blocked_internal_capture_target(dl_url, &orig_chk)
            || subframe_blocked
        {
            if let Some(client) = cdp_for_cancel {
                let _ = client.browser_cancel_download(guid).await;
            }
            return;
        }

        let exported = self.export_cookies_persist().await;
        let cookie_hdr = cookie_header_for_url(&exported, dl_url);

        let dl_or_cancel = {
            let mut inner = self.shared.inner.lock();
            let same_live_cdp = match (&cdp_for_cancel, &inner.cdp) {
                (Some(orig), Some(cur)) => orig.same_connection(cur) && !cur.is_closed(),
                (None, None) => true,
                _ => false,
            };
            if inner.shut_down
                || inner.session_seq != snap_seq
                || inner.cancel_gen != snap_cancel_gen
                || !same_live_cdp
            {
                Err(cdp_for_cancel.or_else(|| inner.cdp.clone()))
            } else {
                inner.flow_stop.notify_waiters();
                let orig_url = if inner.context.orig_url.is_empty() {
                    dl_url.to_string()
                } else {
                    inner.context.orig_url.clone()
                };
                let referer = if inner.current_url.is_empty() {
                    orig_url.clone()
                } else {
                    inner.current_url.clone()
                };
                let fname = if !sugg.trim().is_empty() {
                    sanitize_filename(sugg)
                } else {
                    guess_preintercept_filename(dl_url, &orig_url)
                };
                let cached_req_hdrs = inner
                    .recent_req_headers
                    .get(dl_url)
                    .cloned()
                    .unwrap_or_default();
                let headers = build_capture_request_headers(
                    &cached_req_hdrs,
                    &inner.user_agent,
                    &referer,
                    &cookie_hdr,
                    &inner.accept_language,
                );
                let host_key = {
                    let k = host_key_from_url(&orig_url);
                    if k.is_empty() {
                        host_key_from_url(dl_url)
                    } else {
                        k
                    }
                };
                let part_path = inner.staging_dir.join(sanitize_filename(guid));
                let dl = LiveBrowserDownload {
                    guid: guid.to_string(),
                    orig_url,
                    url: dl_url.to_string(),
                    filename: fname.clone(),
                    headers: headers.clone(),
                    host_key: host_key.clone(),
                    route_id: inner.context.route_id.clone(),
                    part_path,
                    total_bytes: 0,
                    received_bytes: 0,
                    last_bytes: 0,
                    last_tick: Instant::now(),
                    ewma_bps: 0.0,
                    session_seq: inner.session_seq,
                    cancelled: false,
                    completed: false,
                };
                inner.live_downloads.insert(guid.to_string(), dl.clone());
                inner.emit(CaptureEvent::BrowserStreamStarted {
                    guid: dl.guid.clone(),
                    url: dl.url.clone(),
                    filename: dl.filename.clone(),
                    total_bytes: 0,
                    headers: dl.headers.clone(),
                    host_key: dl.host_key.clone(),
                    route_id: dl.route_id.clone(),
                });
                Ok(dl)
            }
        };
        let dl = match dl_or_cancel {
            Ok(dl) => dl,
            Err(cdp_opt) => {
                if let Some(client) = cdp_opt {
                    let _ = client.browser_cancel_download(guid).await;
                }
                return;
            }
        };
        self.emit_activity(true, "streaming", &dl.url, 0, 0, None);
    }

    async fn on_download_progress(&self, params: &Value) {
        let guid = params.get("guid").and_then(|v| v.as_str()).unwrap_or("");
        if guid.is_empty() {
            return;
        }
        let state_str = params.get("state").and_then(|v| v.as_str()).unwrap_or("");
        let received = params
            .get("receivedBytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total = params
            .get("totalBytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let file_path_str = params
            .get("filePath")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let (stage_root, completed_dl, failed_info) = {
            let mut inner = self.shared.inner.lock();
            let stage_root = inner.staging_dir.clone();
            let Some(dl) = inner.live_downloads.get_mut(guid) else {
                return;
            };
            let now = Instant::now();
            let dt = now
                .saturating_duration_since(dl.last_tick)
                .as_secs_f64()
                .max(0.05);
            let delta = received.saturating_sub(dl.last_bytes);
            if delta > 0 {
                let inst_bps = (delta as f64) / dt;
                dl.ewma_bps = if dl.ewma_bps <= 0.0 {
                    inst_bps
                } else {
                    0.35 * inst_bps + 0.65 * dl.ewma_bps
                };
                dl.last_tick = now;
            }
            dl.last_bytes = received;
            dl.received_bytes = received;
            if total > 0 {
                dl.total_bytes = total;
            }
            if !file_path_str.is_empty() {
                if let Some(safe_fp) =
                    resolve_safe_staging_path(file_path_str, &[stage_root.as_path()])
                {
                    dl.part_path = safe_fp;
                } else {
                    warn!(guid, "Refused Browser.downloadProgress filePath outside staging_dir");
                }
            }
            let speed_bps = dl.ewma_bps;
            let tot = dl.total_bytes;
            let cancelled = dl.cancelled;
            let was_completed = dl.completed;

            let mut done_dl = None;
            let mut fail_info = None;
            if state_str == "completed" && !dl.completed {
                dl.completed = true;
                done_dl = Some(dl.clone());
            } else if state_str == "canceled" && !dl.cancelled && !dl.completed {
                dl.cancelled = true;
                fail_info = Some((dl.part_path.clone(), dl.session_seq));
            }
            if !cancelled && !was_completed {
                inner.emit(CaptureEvent::BrowserStreamProgress {
                    guid: guid.to_string(),
                    received_bytes: received,
                    total_bytes: tot,
                    speed_bps,
                });
            }
            if state_str == "canceled" && !was_completed {
                inner.live_downloads.remove(guid);
            }
            (stage_root, done_dl, fail_info)
        };

        if let Some(dl) = completed_dl {
            let mgr = self.clone();
            tokio::spawn(async move {
                mgr.finalize_completed_browser_stream(dl, stage_root).await;
            });
        } else if let Some((part_path, seq)) = failed_info {
            unlink_safe_staging_file(&part_path, &[stage_root.as_path()]);
            self.shared
                .inner
                .lock()
                .emit(CaptureEvent::BrowserStreamFailed {
                    guid: guid.to_string(),
                    error: "Browser download cancelled".into(),
                });
            if !self.has_active_stream() {
                self.close_internal(false, false, Some(seq)).await;
            }
        }
    }

    async fn finalize_completed_browser_stream(
        &self,
        dl: LiveBrowserDownload,
        stage_root: PathBuf,
    ) {
        let raw_s = dl.part_path.to_string_lossy().into_owned();
        let base_part = if let Some(stripped) = raw_s.strip_suffix(".crdownload") {
            PathBuf::from(stripped)
        } else {
            dl.part_path.clone()
        };
        let mut cr_os = base_part.as_os_str().to_os_string();
        cr_os.push(".crdownload");
        let cr_cand = PathBuf::from(cr_os);

        // Wait up to 3s for Windows Defender / Chrome to finalize `.crdownload` -> final file rename
        let mut eff_part = base_part.clone();
        if !eff_part.exists() && cr_cand.exists() {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if eff_part.exists() || !cr_cand.exists() {
                    break;
                }
                {
                    let inner = self.shared.inner.lock();
                    if inner.shut_down || !inner.live_downloads.contains_key(&dl.guid) {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            if !eff_part.exists() && cr_cand.exists() {
                eff_part = cr_cand;
            }
        }

        let Some(safe_path) =
            resolve_safe_staging_path(&eff_part.to_string_lossy(), &[stage_root.as_path()])
                .filter(|p| p.is_file())
        else {
            let should_close = {
                let mut inner = self.shared.inner.lock();
                let removed = inner.live_downloads.remove(&dl.guid);
                if inner.shut_down || removed.is_none() {
                    return;
                }
                inner.emit(CaptureEvent::BrowserStreamFailed {
                    guid: dl.guid.clone(),
                    error: "Completed staging file is missing or failed containment check".into(),
                });
                inner.session_seq == dl.session_seq && !inner.has_active_stream()
            };
            if should_close {
                self.emit_activity(false, "idle", "", 0, 0, Some(false));
                self.close_internal(false, false, Some(dl.session_seq)).await;
            }
            return;
        };

        let cookie_hdr = dl
            .headers
            .get("Cookie")
            .cloned()
            .unwrap_or_default();
        let referer = dl
            .headers
            .get("Referer")
            .cloned()
            .unwrap_or_else(|| dl.orig_url.clone());
        let user_agent = dl
            .headers
            .get("User-Agent")
            .cloned()
            .unwrap_or_else(|| DEFAULT_CAPTURE_USER_AGENT.into());

        let should_close = {
            let mut inner = self.shared.inner.lock();
            let removed = inner.live_downloads.remove(&dl.guid);
            if inner.shut_down || removed.is_none() {
                return;
            }
            inner.emit(CaptureEvent::BrowserStreamFinished {
                guid: dl.guid.clone(),
                staging_path: safe_path.clone(),
                filename: dl.filename.clone(),
                total_bytes: dl.total_bytes.max(dl.received_bytes),
            });
            inner.emit(CaptureEvent::Completed(CaptureResult {
                orig_url: dl.orig_url,
                final_url: dl.url,
                filename: dl.filename,
                referer,
                user_agent,
                cookie_header: cookie_hdr,
                headers: dl.headers,
                host_key: dl.host_key,
                route_id: dl.route_id,
                content_length: dl.total_bytes.max(dl.received_bytes),
                supports_range: false,
                downloaded_file: Some(safe_path),
            }));
            inner.session_seq == dl.session_seq && !inner.has_active_stream()
        };
        if should_close {
            self.emit_activity(false, "idle", "", 0, 0, Some(false));
            self.close_internal(false, false, Some(dl.session_seq)).await;
        }
    }

    // -----------------------------------------------------------------------
    // Cookie Export, Activity Emission & Process Teardown
    // -----------------------------------------------------------------------

    async fn export_cookies_persist(&self) -> Vec<crate::cookies::StoredCookie> {
        let cdp = self.shared.inner.lock().cdp.clone();
        let Some(client) = cdp else {
            return Vec::new();
        };
        if client.is_closed() {
            return Vec::new();
        }
        match client.storage_get_cookies().await {
            Ok(cookies) => {
                if !cookies.is_empty() {
                    let _ = save_capture_cookies(&cookies);
                }
                cookies
            }
            Err(_) => Vec::new(),
        }
    }

    fn emit_idle_if_still_active_session(&self, cur_seq: u64, my_cancel_gen: u64) {
        let mut inner = self.shared.inner.lock();
        if !inner.shut_down && inner.cancel_gen == my_cancel_gen && inner.session_seq == cur_seq {
            let idle = CaptureActivity::default();
            inner.last_activity = idle.clone();
            inner.emit(CaptureEvent::Activity(idle));
        }
    }

    fn emit_activity(
        &self,
        active: bool,
        state: &str,
        url: &str,
        countdown_seconds: u32,
        countdown_total: u32,
        visible_override: Option<bool>,
    ) {
        let mut inner = self.shared.inner.lock();
        let eff_url = if !url.is_empty() {
            url.to_string()
        } else if !inner.current_url.is_empty() {
            inner.current_url.clone()
        } else {
            inner.context.orig_url.clone()
        };
        let browser_visible = if !active {
            false
        } else {
            visible_override.unwrap_or(!(inner.window_hidden || inner.headless_mode))
        };
        let host = if active {
            status_host_from_url(&eff_url)
        } else {
            String::new()
        };
        let label = if active {
            match state {
                "human_gate" => HUMAN_GATE_BANNER_TEXT.into(),
                "countdown" => format!("Waiting {countdown_seconds}s on {host}"),
                "advancing" => format!("Advancing capture flow on {host}"),
                "streaming" => format!("Capturing download from {host}"),
                _ => format!("Probing {host} via {}", inner.browser_short_name),
            }
        } else {
            String::new()
        };
        let act = CaptureActivity {
            active,
            state: if active {
                state.to_string()
            } else {
                "idle".into()
            },
            host,
            label,
            countdown_seconds: if active { countdown_seconds } else { 0 },
            countdown_total: if active {
                countdown_total.max(countdown_seconds)
            } else {
                0
            },
            browser_visible,
        };
        inner.last_activity = act.clone();
        inner.emit(CaptureEvent::Activity(act));
    }

    async fn close_internal(
        &self,
        force: bool,
        skip_cookie_export: bool,
        expected_session_seq: Option<u64>,
    ) {
        let _guard = self.shared.launch_lock.lock().await;
        let cdp = {
            let inner = self.shared.inner.lock();
            if let Some(exp) = expected_session_seq
                && inner.session_seq != exp {
                    return;
                }
            if !force && inner.has_active_stream() {
                return;
            }
            inner.cdp.clone()
        };
        if !skip_cookie_export {
            self.export_cookies_persist().await;
        }
        let (should_proceed, cdp_now) = {
            let inner = self.shared.inner.lock();
            let seq_ok = expected_session_seq
                .map(|e| inner.session_seq == e)
                .unwrap_or(true);
            let stream_ok = force || !inner.has_active_stream();
            (seq_ok && stream_ok, inner.cdp.clone())
        };
        if !should_proceed {
            return;
        }
        if force {
            let drained: Vec<LiveBrowserDownload> = {
                let mut inner = self.shared.inner.lock();
                inner.live_downloads.drain().map(|(_, d)| d).collect()
            };
            let stage_root = self.shared.inner.lock().staging_dir.clone();
            for d in drained {
                if let Some(ref c) = cdp_now {
                    let _ = c.browser_cancel_download(&d.guid).await;
                }
                unlink_safe_staging_file(&d.part_path, &[stage_root.as_path()]);
            }
        }
        if let Some(ref c) = cdp_now
            && !c.is_closed() && c.browser_close().await.is_ok() {
                // Allow Chromium to write clean exit_type into Preferences before force-killing
                tokio::time::sleep(Duration::from_millis(350)).await;
            }
        self.terminate_proc(cdp.as_ref()).await;
    }

    async fn terminate_proc(&self, expected_cdp: Option<&CdpClient>) {
        let (cdp, pid, child, ephemeral, promoting, drained, stage_root) = {
            let mut inner = self.shared.inner.lock();
            if let Some(exp) = expected_cdp
                && !inner.cdp.as_ref().is_some_and(|c| c.same_connection(exp))
            {
                return;
            }
            inner.flow_stop.notify_waiters();
            let cdp = inner.cdp.take();
            let pid = inner.pid.take();
            let child = inner.child.take();
            let ep = inner.ephemeral_profile_dir.take();
            inner.relay = None;
            inner.primary_target_id.clear();
            inner.primary_session_id.clear();
            inner.allowed_page_targets.clear();
            inner.allowed_target_sessions.clear();
            inner.visited_primary_targets.clear();
            inner.configured_targets.clear();
            inner.grace_popup_targets.clear();
            inner.unwrap_flag_script_ids.clear();
            inner.guard_script_ids.clear();
            inner.browser_fetch_enabled = true;
            inner.last_post_at = None;
            inner.accept_language.clear();
            inner.active_proxy_sig = (String::new(), String::new(), String::new());
            inner.active_upstream_proxy_sig = None;
            inner.proxy_auth = (String::new(), String::new());
            inner.proxy_auth_attempted.clear();
            inner.window_minimized = false;
            inner.window_hidden = false;
            inner.headless_mode = false;
            inner.in_human_gate = false;
            let promoting = inner.promoting_headless_seq == Some(inner.session_seq);
            let drained: Vec<LiveBrowserDownload> = if inner.shut_down {
                inner.live_downloads.drain().map(|(_, d)| d).collect()
            } else {
                let incomplete_guids: Vec<String> = inner
                    .live_downloads
                    .iter()
                    .filter(|(_, d)| !d.completed || d.cancelled)
                    .map(|(k, _)| k.clone())
                    .collect();
                incomplete_guids
                    .into_iter()
                    .filter_map(|g| inner.live_downloads.remove(&g))
                    .collect()
            };
            let stage_root = inner.staging_dir.clone();
            (cdp, pid, child, ep, promoting, drained, stage_root)
        };

        if let Some(c) = cdp {
            c.close().await;
        }
        for d in drained {
            unlink_safe_staging_file(&d.part_path, &[stage_root.as_path()]);
        }
        if let Some(p) = pid {
            tokio::task::spawn_blocking(move || {
                kill_process_tree(p);
                if let Some(mut ch) = child {
                    let _ = ch.wait();
                }
            })
            .await
            .ok();
        } else if let Some(mut ch) = child {
            tokio::task::spawn_blocking(move || {
                let _ = ch.wait();
            })
            .await
            .ok();
        }
        if let Some(ep) = ephemeral {
            let _ = safe_rmtree(&ep);
        }
        if !promoting {
            self.emit_activity(false, "idle", "", 0, 0, Some(false));
        }
    }
}

fn upstream_socks_relay_sig(host: &str, port: u16, user: &str, pass: &str) -> String {
    json!(["socks5", host, port, user, pass]).to_string()
}

/// Strip any embedded `user:pass@` credentials from a proxy URL so Chromium `--proxy-server`
/// only ever receives `scheme://host:port` (no credential leak into argv and no parser error),
/// returning `(clean_server_arg, username, password)` for CDP `Fetch.authRequired`.
pub(crate) fn split_proxy_url_credentials(
    raw_url: &str,
    fallback_user: &str,
    fallback_pass: &str,
) -> (String, String, String) {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return (
            String::new(),
            fallback_user.to_string(),
            fallback_pass.to_string(),
        );
    }
    if let Ok(parsed) = Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
    {
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host_fmt = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let clean_server = match parsed.port() {
            Some(port) => format!("{scheme}://{host_fmt}:{port}"),
            None => format!("{scheme}://{host_fmt}"),
        };
        let parsed_user = percent_decode_utf8(parsed.username());
        let parsed_pass = parsed.password().map(percent_decode_utf8).unwrap_or_default();
        let (user, pass) = if !parsed_user.is_empty() || !parsed_pass.is_empty() {
            (parsed_user, parsed_pass)
        } else {
            (fallback_user.to_string(), fallback_pass.to_string())
        };
        return (clean_server, user, pass);
    }
    (
        trimmed.to_string(),
        fallback_user.to_string(),
        fallback_pass.to_string(),
    )
}

// ---------------------------------------------------------------------------
// Cross-platform Chromium Process Spawning (Unix setsid / Win32 SW_SHOWNOACTIVATE)
// ---------------------------------------------------------------------------

fn spawn_chromium_process(
    program: &str,
    args: &[String],
    hidden: bool,
) -> Result<(u32, Option<std::process::Child>), CaptureError> {
    #[cfg(windows)]
    {
        if hidden && let Ok(pid) = spawn_windows_noactivate(program, args) {
            return Ok((pid, None));
        }
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(
            aether_core::platform::CREATE_NO_WINDOW
                | aether_core::platform::CREATE_NEW_PROCESS_GROUP,
        );
        let child = cmd.spawn()?;
        let pid = child.id();
        Ok((pid, Some(child)))
    }

    #[cfg(unix)]
    {
        let _ = hidden;
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Place Chromium in its own session / process group so `kill_process_tree(pid)`
        // cleanly terminates the browser and all renderer/GPU children.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn()?;
        let pid = child.id();
        Ok((pid, Some(child)))
    }
}

#[cfg(windows)]
fn spawn_windows_noactivate(program: &str, args: &[String]) -> Result<u32, CaptureError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, CREATE_NEW_PROCESS_GROUP, PROCESS_INFORMATION, STARTF_USESHOWWINDOW,
        STARTUPINFOW,
    };

    const SW_SHOWNOACTIVATE: u16 = 4;

    fn quote_win_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
            return arg.to_string();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..(backslashes * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    }

    let mut cmdline = quote_win_arg(program);
    for a in args {
        cmdline.push(' ');
        cmdline.push_str(&quote_win_arg(a));
    }
    let mut wide_cmd: Vec<u16> = OsStr::new(&cmdline)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNOACTIVATE;

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            std::ptr::null(),
            wide_cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NEW_PROCESS_GROUP,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(CaptureError::Io(std::io::Error::last_os_error()));
    }
    let pid = pi.dwProcessId;
    unsafe {
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
    }
    Ok(pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use tempfile::tempdir;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;
    use tokio_tungstenite::tungstenite::Message;

    #[test]
    fn profile_crash_normalization_liveness_staging_pruning_and_containment() {
        let dir = tempdir().unwrap();
        let prof = dir.path().join("profile");
        let default_dir = prof.join("Default");
        fs::create_dir_all(&default_dir).unwrap();
        let prefs = default_dir.join("Preferences");
        fs::write(
            &prefs,
            r#"{"profile":{"exit_type":"Crashed","exited_cleanly":false,"name":"Capture"}}"#,
        )
        .unwrap();

        normalize_profile_exit_state(&prof);
        let updated: Value = serde_json::from_str(&fs::read_to_string(&prefs).unwrap()).unwrap();
        assert_eq!(updated["profile"]["exit_type"], json!("Normal"));
        assert_eq!(updated["profile"]["exited_cleanly"], json!(true));

        // Unix SingletonLock liveness check
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let lock = prof.join("SingletonLock");
            // Live current process PID -> live = true
            symlink(format!("localhost-{}", std::process::id()), &lock).unwrap();
            assert!(is_chromium_profile_live(&prof));
            fs::remove_file(&lock).unwrap();
            // Dead high PID -> live = false
            symlink("localhost-99999999", &lock).unwrap();
            assert!(!is_chromium_profile_live(&prof));
        }

        // Staging path containment rejects traversal and symlinks
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let ok_file = staging.join("dl-1234.bin");
        fs::write(&ok_file, b"ok").unwrap();
        assert!(resolve_safe_staging_path(&ok_file.to_string_lossy(), &[&staging]).is_some());

        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"secret").unwrap();
        assert!(resolve_safe_staging_path(&outside.to_string_lossy(), &[&staging]).is_none());
        let traversal = staging.join("..").join("outside.txt");
        assert!(resolve_safe_staging_path(&traversal.to_string_lossy(), &[&staging]).is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let evil_link = staging.join("evil.bin");
            symlink(&outside, &evil_link).unwrap();
            assert!(resolve_safe_staging_path(&evil_link.to_string_lossy(), &[&staging]).is_none());
        }

        // Dead ephemeral profile pruning
        let dead_ep = dir.path().join("profile-session-12345");
        fs::create_dir_all(&dead_ep).unwrap();
        prune_stale_staging_dir(&staging, &HashSet::new(), None);
        assert!(!dead_ep.exists());
    }

    #[tokio::test]
    async fn fileq_single_slot_contention_aborts_chrome_waits_450ms_and_emits_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let methods_srv = methods_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                methods_srv.lock().push(method.clone());
                let resp = match method.as_str() {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into())).await.unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/slot-test");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.context.orig_url = "https://fileq.net/abc123".into();
        }

        let ctx = mgr.shared.inner.lock().context.clone();
        let mgr_task = mgr.clone();
        let started = Instant::now();
        let handle = tokio::spawn(async move {
            mgr_task
                .handle_preintercept_download(
                    "https://s2.fileq.net/d/1234567890ab/archive.zip".into(),
                    HashMap::new(),
                    ctx,
                    "https://fileq.net/abc123".into(),
                    DEFAULT_CAPTURE_USER_AGENT.into(),
                    1,
                    0,
                    "REQ-1".into(),
                    true,
                    Some(CdpResponseClassification {
                        is_download: true,
                        filename: "archive.zip".into(),
                        content_length: 1024 * 1024,
                        supports_range: true,
                    }),
                    None,
                )
                .await;
        });

        // Expect PreInterceptDownload and respond with 503 single-slot contention
        let mut saw_retry = false;
        let mut saw_completed = false;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .ok()
            .flatten()
        {
            match ev {
                CaptureEvent::PreInterceptDownload { verdict_tx, .. } => {
                    let _ = verdict_tx.send(PreInterceptVerdict::Rejected {
                        reason: "HTTP 503 Parallel downloads are not allowed".into(),
                    });
                }
                CaptureEvent::PreInterceptRetry { filename, .. } => {
                    assert_eq!(filename, "archive.zip");
                    assert!(
                        started.elapsed() >= Duration::from_millis(400),
                        "must wait ~450ms after aborting Chrome before native retry"
                    );
                    saw_retry = true;
                }
                CaptureEvent::Completed(res) => {
                    assert_eq!(res.filename, "archive.zip");
                    saw_completed = true;
                    break;
                }
                _ => {}
            }
        }
        handle.await.unwrap();
        assert!(saw_retry, "expected PreInterceptRetry event");
        assert!(saw_completed, "expected Completed event");
        assert!(
            methods_seen.lock().iter().any(|m| m == "Fetch.failRequest"),
            "expected Chrome paused Response to be aborted via Fetch.failRequest"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn human_gate_enforces_zero_click_and_emits_captcha_required() {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 5;
            inner.context.orig_url = "https://1fichier.com/?xyz".into();
            inner.current_url = "https://1fichier.com/?xyz".into();
        }

        let probe_json = json!({
            "state": "human_gate",
            "reason": "turnstile",
            "url": "https://1fichier.com/?xyz",
            "seconds": 0
        })
        .to_string();

        mgr.handle_flow_probe_result(&probe_json, 5, "SID-1", false)
            .await;

        let mut saw_activity = false;
        let mut saw_captcha = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::Activity(a) if a.state == "human_gate" && a.browser_visible => {
                    saw_activity = true;
                }
                CaptureEvent::CaptchaRequired { host, .. } if host == "1fichier.com" => {
                    saw_captcha = true;
                }
                _ => {}
            }
        }
        assert!(saw_activity);
        assert!(saw_captcha);
        assert_eq!(mgr.shared.inner.lock().flow_step_count, 0, "0-click policy violated");
    }

    #[tokio::test]
    async fn cancel_bumps_session_seq_and_emits_cancelled() {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        mgr.shared.inner.lock().event_tx = Some(tx);
        let seq1 = mgr.session_seq();
        let seq2 = mgr.cancel().await;
        assert!(seq2 > seq1);
        let ev = rx.try_recv().unwrap();
        assert!(matches!(ev, CaptureEvent::Cancelled));
    }
}

#[cfg(test)]
mod extra_chromium_tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;
    use tokio_tungstenite::tungstenite::Message;

    #[tokio::test]
    async fn negative_preintercept_verdict_bypasses_exact_url_and_resumes_chrome() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let methods_srv = methods_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                methods_srv.lock().push(method.clone());
                let resp = match method.as_str() {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into())).await.unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/reject-test");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 2;
            inner.context.orig_url = "https://cdn-host.example/file/1".into();
            inner.context.auto_advance = false;
        }

        let ctx = mgr.shared.inner.lock().context.clone();
        let bad_url = "https://dl1.cdn-host.example/download/fake-html-gate".to_string();
        let sibling_url = "https://dl1.cdn-host.example/download/real-file.zip";
        let mgr_task = mgr.clone();
        let bad_clone = bad_url.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .handle_preintercept_download(
                    bad_clone,
                    HashMap::new(),
                    ctx,
                    "https://cdn-host.example/file/1".into(),
                    DEFAULT_CAPTURE_USER_AGENT.into(),
                    2,
                    0,
                    "REQ-2".into(),
                    false,
                    None,
                    None,
                )
                .await;
        });

        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .ok()
            .flatten()
        {
            if let CaptureEvent::PreInterceptDownload { verdict_tx, .. } = ev {
                let _ = verdict_tx.send(PreInterceptVerdict::Rejected {
                    reason: "received text/html instead of binary".into(),
                });
                break;
            }
        }
        handle.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(is_preintercept_bypassed(&bad_url));
        assert!(!is_preintercept_bypassed(sibling_url));
        assert!(
            methods_seen
                .lock()
                .iter()
                .any(|m| m == "Fetch.continueRequest"),
            "expected paused Request to be resumed via Fetch.continueRequest"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn countdown_tracks_totals_and_reveals_on_three_identical_hidden_ticks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let set_bounds_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sb_srv = set_bounds_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                let resp = match method {
                    "Browser.getWindowForTarget" => json!({
                        "id": id,
                        "result": { "windowId": 7, "bounds": { "left": -2400, "top": -2400, "windowState": "normal" } }
                    }),
                    "Browser.setWindowBounds" => {
                        sb_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                        json!({ "id": id, "result": {} })
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into())).await.unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/stall-test");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 9;
            inner.primary_target_id = "T1".into();
            inner.primary_session_id = "S1".into();
            inner.window_hidden = true;
            inner.context.orig_url = "https://host.example/file".into();
            inner.current_url = "https://host.example/file".into();
        }

        let tick_15 = json!({"state": "countdown", "seconds": 15, "url": "https://host.example/file"}).to_string();
        let tick_12 = json!({"state": "countdown", "seconds": 12, "url": "https://host.example/file"}).to_string();

        mgr.handle_flow_probe_result(&tick_15, 9, "S1", false).await;
        // Three identical ticks at 12s -> triggers stall reveal!
        mgr.handle_flow_probe_result(&tick_12, 9, "S1", false).await;
        mgr.handle_flow_probe_result(&tick_12, 9, "S1", false).await;
        mgr.handle_flow_probe_result(&tick_12, 9, "S1", false).await;

        let mut last_cd = None;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::Activity(a) = ev
                && a.state == "countdown" {
                    last_cd = Some(a);
                }
        }
        let cd = last_cd.unwrap();
        assert_eq!(cd.countdown_seconds, 12);
        assert_eq!(cd.countdown_total, 15);
        assert!(cd.browser_visible, "stall after 3 identical ticks must reveal window");
        assert!(set_bounds_seen.load(std::sync::atomic::Ordering::SeqCst));
        cdp.close().await;
    }

    #[tokio::test]
    async fn click_loop_enforces_popup_retry_cap_and_global_12_click_cap() {
        let mgr = CaptureSessionManager::new();
        let (tx, _rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 11;
            inner.context.orig_url = "https://host.example/file".into();
            inner.current_url = "https://host.example/file".into();
        }
        let click_probe =
            json!({"state": "clicked", "step": "Free Download", "url": "https://host.example/file"})
                .to_string();
        // 4 popup retries -> stops incrementing after 3 retries
        for _ in 0..5 {
            mgr.handle_flow_probe_result(&click_probe, 11, "S1", true)
                .await;
        }
        assert_eq!(mgr.shared.inner.lock().flow_step_count, MAX_POPUP_RETRY_CLICKS);

        // Fresh session: 15 normal clicks -> capped strictly at 12
        {
            let mut inner = mgr.shared.inner.lock();
            inner.session_seq = 12;
            inner.flow_step_count = 0;
            inner.popup_retry_count = 0;
        }
        for _ in 0..15 {
            mgr.handle_flow_probe_result(&click_probe, 12, "S1", false)
                .await;
        }
        assert_eq!(mgr.shared.inner.lock().flow_step_count, MAX_FLOW_CLICK_STEPS);
    }

    #[test]
    fn launch_args_match_v1_8_14_flags_for_headless_and_visible_with_proxy() {
        let prof = Path::new("/tmp/aether-prof");
        let headless_args = build_chromium_launch_args(
            prof,
            9222,
            "http://127.0.0.1:8888",
            true,
            true,
            None,
            &[],
        );
        assert!(headless_args.contains(&"--remote-debugging-port=9222".to_string()));
        assert!(headless_args.contains(&"--remote-debugging-address=127.0.0.1".to_string()));
        assert!(headless_args.contains(&"--password-store=basic".to_string()));
        assert!(headless_args.contains(&"--hide-crash-restore-bubble".to_string()));
        assert!(headless_args.contains(&"--disable-background-timer-throttling".to_string()));
        assert!(headless_args.contains(&"--window-size=1040,760".to_string()));
        assert!(headless_args.contains(&"--proxy-server=http://127.0.0.1:8888".to_string()));
        assert!(headless_args.contains(&"--proxy-bypass-list=localhost;127.0.0.1;[::1]".to_string()));
        assert!(headless_args.contains(&"--headless=new".to_string()));

        let win_hidden_args = build_chromium_launch_args(
            prof,
            9223,
            "",
            true,
            false,
            Some((-3000, -2500)),
            &[],
        );
        assert!(win_hidden_args.contains(&"--window-position=-3000,-2500".to_string()));
        assert!(win_hidden_args.contains(&"--app=about:blank".to_string()));
        assert!(!win_hidden_args.contains(&"--headless=new".to_string()));
    }

    #[tokio::test]
    async fn terminate_proc_matches_cloned_cdp_via_same_connection_and_cleans_up() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = accept_async(tcp).await.unwrap();
                tokio::spawn(async move {
                    while let Some(Ok(_)) = ws.next().await {}
                });
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/term-test");
        let cdp_active = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let cdp_other = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let cdp_clone = cdp_active.clone();

        let dir = tempfile::tempdir().unwrap();
        let ep = dir.path().join("profile-session-9999");
        fs::create_dir_all(&ep).unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp_active.clone());
            inner.ephemeral_profile_dir = Some(ep.clone());
        }

        // Unrelated CdpClient MUST NOT tear down the active connection
        mgr.terminate_proc(Some(&cdp_other)).await;
        assert!(mgr.shared.inner.lock().cdp.is_some());
        assert!(ep.exists());

        // Cloned CdpClient MUST match via same_connection() and clean up state + ephemeral profile
        mgr.terminate_proc(Some(&cdp_clone)).await;
        assert!(mgr.shared.inner.lock().cdp.is_none());
        assert!(cdp_active.is_closed());
        assert!(!ep.exists(), "ephemeral profile must be deleted on terminate_proc");
        cdp_other.close().await;
    }

    #[tokio::test]
    async fn subframe_fetch_request_never_bypasses_gating_for_other_or_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let methods_srv = methods_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                methods_srv.lock().push(method);
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into())).await.unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/subframe-req");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.primary_target_id = "MAIN-FRAME-1".into();
            inner.context.orig_url = "https://1fichier.com/?abc".into();
            inner.current_url = "https://1fichier.com/?abc".into();
        }

        // Third-party subframe with resourceType="Other" AND redirectedRequestId must NOT pre-intercept
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "R-SUB-1",
                "frameId": "THIRD-PARTY-IFRAME",
                "resourceType": "Other",
                "redirectedRequestId": "R-PREV",
                "request": {
                    "url": "https://evil-ad.example/download/payload.zip",
                    "method": "GET",
                    "headers": {}
                }
            }),
            None,
        )
        .await;

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!mgr.shared.inner.lock().preintercept_claimed);
        assert!(rx.try_recv().is_err(), "third-party subframe must not trigger pre-intercept");
        assert!(methods_seen.lock().iter().any(|m| m == "Fetch.continueRequest"));
        cdp.close().await;
    }

    #[tokio::test]
    async fn download_will_begin_validates_frame_id_and_cancels_third_party_subframe() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let canceled_guids = Arc::new(Mutex::new(Vec::<String>::new()));
        let cg_srv = canceled_guids.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Browser.cancelDownload"
                    && let Some(g) = req["params"]["guid"].as_str()
                {
                    cg_srv.lock().push(g.to_string());
                }
                let resp = match method {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into())).await.unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/dl-frame");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.primary_target_id = "MAIN-FRAME-1".into();
            inner.context.orig_url = "https://1fichier.com/?abc".into();
        }

        // Malicious third-party iframe download must be cancelled immediately
        mgr.on_download_will_begin(&json!({
            "guid": "G-EVIL",
            "frameId": "AD-IFRAME-99",
            "url": "https://evil-driveby.example/malware.exe",
            "suggestedFilename": "malware.exe"
        }))
        .await;
        assert!(canceled_guids.lock().contains(&"G-EVIL".to_string()));
        assert!(!mgr.shared.inner.lock().live_downloads.contains_key("G-EVIL"));
        assert!(rx.try_recv().is_err());

        // Main-frame download is accepted
        mgr.on_download_will_begin(&json!({
            "guid": "G-MAIN",
            "frameId": "MAIN-FRAME-1",
            "url": "https://a-12.1fichier.com/c12345",
            "suggestedFilename": "archive.zip"
        }))
        .await;
        assert!(!canceled_guids.lock().contains(&"G-MAIN".to_string()));
        assert!(mgr.shared.inner.lock().live_downloads.contains_key("G-MAIN"));
        let ev = rx.try_recv().unwrap();
        assert!(matches!(ev, CaptureEvent::BrowserStreamStarted { guid, .. } if guid == "G-MAIN"));
        cdp.close().await;
    }

    #[tokio::test]
    async fn preintercept_cancel_during_cookie_export_aborts_fetch_and_superseded_never_emits() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let failed_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let fr_srv = failed_reqs.clone();
        let release_cookies = Arc::new(Notify::new());
        let rc_srv = release_cookies.clone();
        let cookies_entered = Arc::new(Notify::new());
        let ce_srv = cookies_entered.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.getCookies" {
                    ce_srv.notify_one();
                    rc_srv.notified().await;
                    let resp = json!({ "id": id, "result": { "cookies": [] } });
                    ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                } else {
                    if method == "Fetch.failRequest"
                        && let Some(rid) = req["params"]["requestId"].as_str()
                    {
                        fr_srv.lock().push(rid.to_string());
                    }
                    let resp = json!({ "id": id, "result": {} });
                    ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/cancel-race");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.cancel_gen = 0;
            inner.context.orig_url = "https://host.example/file".into();
        }
        let ctx = mgr.shared.inner.lock().context.clone();
        let mgr_task = mgr.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .handle_preintercept_download(
                    "https://dl1.host.example/file.zip".into(),
                    HashMap::new(),
                    ctx,
                    "https://host.example/file".into(),
                    DEFAULT_CAPTURE_USER_AGENT.into(),
                    1,
                    0,
                    "REQ-CANCEL-1".into(),
                    false,
                    None,
                    None,
                )
                .await;
        });

        // Wait until cookie export is in flight, then cancel
        cookies_entered.notified().await;
        mgr.cancel().await;
        release_cookies.notify_one();
        handle.await.unwrap();

        assert!(
            failed_reqs.lock().contains(&"REQ-CANCEL-1".to_string()),
            "paused Fetch request MUST be aborted when cancelled during cookie export"
        );
        // Drain Cancelled + Activity events; verify no PreInterceptDownload/Retry/Completed leaked
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(
                    ev,
                    CaptureEvent::PreInterceptDownload { .. }
                        | CaptureEvent::PreInterceptRetry { .. }
                        | CaptureEvent::Completed(_)
                ),
                "cancelled/superseded session must never emit pre-intercept or completion events"
            );
        }

        // Also directly test complete_preintercept for a superseded session_seq
        mgr.complete_preintercept(
            1, // stale seq (cancel bumped session_seq to 2)
            CaptureResult {
                orig_url: "https://host.example/file".into(),
                final_url: "https://dl1.host.example/file.zip".into(),
                filename: "file.zip".into(),
                referer: String::new(),
                user_agent: String::new(),
                cookie_header: String::new(),
                headers: HashMap::new(),
                host_key: String::new(),
                route_id: "direct".into(),
                content_length: 100,
                supports_range: true,
                downloaded_file: None,
            },
        )
        .await;
        assert!(
            rx.try_recv().is_err(),
            "superseded session_seq must never emit Completed"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn proxy_url_credentials_split_strips_userinfo_and_supplies_fetch_auth() {
        let (srv, user, pass) = split_proxy_url_credentials(
            "http://aether:tok%3A123%21@127.0.0.1:45678",
            "",
            "",
        );
        assert_eq!(srv, "http://127.0.0.1:45678");
        assert_eq!(user, "aether");
        assert_eq!(pass, "tok:123!");

        let (srv2, user2, pass2) =
            split_proxy_url_credentials("http://127.0.0.1:45678", "u1", "p1");
        assert_eq!(srv2, "http://127.0.0.1:45678");
        assert_eq!(user2, "u1");
        assert_eq!(pass2, "p1");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let auth_payload = Arc::new(Mutex::new(None::<Value>));
        let ap_srv = auth_payload.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                if req["method"].as_str() == Some("Fetch.continueWithAuth") {
                    *ap_srv.lock() = Some(req["params"]["authChallengeResponse"].clone());
                }
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into())).await.unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/proxy-auth");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.proxy_auth = (user.clone(), pass.clone());
        }
        mgr.on_fetch_auth_required(
            &json!({
                "requestId": "AUTH-1",
                "authChallenge": { "source": "Proxy" }
            }),
            None,
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        let sent = auth_payload.lock().clone().expect("expected Fetch.continueWithAuth");
        assert_eq!(sent["response"], "ProvideCredentials");
        assert_eq!(sent["username"], "aether");
        assert_eq!(sent["password"], "tok:123!");
        cdp.close().await;

        // End-to-end check against real LocalSocksHttpRelay Basic auth via resolve_proxy_endpoint
        let mut req = CaptureSessionRequest::new("https://example.com/file.zip");
        req.route = RouteSpec {
            route_id: "socks-test".into(),
            label: "SOCKS5".into(),
            proxy_url: Some("socks5h://u:p@127.0.0.1:9".into()),
            redacted_url: "socks5h://***@127.0.0.1:9".into(),
            is_direct: false,
            scheme: "socks5h".into(),
            host: "127.0.0.1".into(),
            port: 9,
            username: "u".into(),
            password: "p".into(),
            local_address: None,
        };
        let ((relay_srv, relay_user, relay_pass), relay_opt, upstream_sig_opt) =
            mgr.resolve_proxy_endpoint(&req).await.unwrap();
        let relay = relay_opt.expect("authenticated socks5h must start LocalSocksHttpRelay");
        assert!(upstream_sig_opt.is_some());
        assert_eq!(relay_srv, relay.listen_url);
        assert!(
            !relay_srv.contains('@'),
            "--proxy-server arg must NEVER embed credentials"
        );
        assert_eq!(relay_user, relay.auth_username);
        assert_eq!(relay_pass, relay.auth_password);
        assert!(!relay_pass.is_empty());
    }

    #[tokio::test]
    async fn unwrap_mode_exempts_magnet_links_and_missing_staging_file_fails_cleanly() {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Test";
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 3;
            inner.primary_target_id = "MAIN-1".into();
            inner.unwrap_mode = true;
            inner.context.orig_url = "https://short.example/go".into();
        }
        mgr.on_target_changed(&json!({
            "targetInfo": {
                "type": "page",
                "targetId": "POPUP-1",
                "url": magnet
            }
        }))
        .await;

        let mut saw_unwrapped = false;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::UnwrappedUrl { url } = ev {
                assert_eq!(url, magnet);
                saw_unwrapped = true;
            }
        }
        assert!(saw_unwrapped, "unwrap_mode must emit magnet: links without SSRF rejection");

        #[cfg(unix)]
        {
            assert!(is_proc_stat_zombie("4242 (chrome (main)) Z 1 4242 4242 0 -1"));
            assert!(is_proc_stat_zombie("4242 (chromium) X 1 4242"));
            assert!(!is_proc_stat_zombie("4242 (chrome (main)) S 1 4242 4242 0 -1"));
            assert!(!is_proc_stat_zombie("4242 (chromium) R 1 4242"));
        }

        // finalize_completed_browser_stream MUST fail if file does not exist on disk
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let missing_path = staging.join("deleted-by-av.bin");
        let dl = LiveBrowserDownload {
            guid: "G-MISS".into(),
            orig_url: "https://example.com/a".into(),
            url: "https://example.com/a.bin".into(),
            filename: "a.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path: missing_path,
            total_bytes: 100,
            received_bytes: 100,
            last_bytes: 100,
            last_tick: Instant::now(),
            ewma_bps: 100.0,
            session_seq: 4,
            cancelled: false,
            completed: true,
        };
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx2);
            inner.session_seq = 4;
            inner.live_downloads.insert("G-MISS".into(), dl.clone());
        }
        mgr.finalize_completed_browser_stream(dl, staging).await;
        let mut saw_failed = false;
        while let Ok(ev) = rx2.try_recv() {
            assert!(!matches!(
                ev,
                CaptureEvent::BrowserStreamFinished { .. } | CaptureEvent::Completed(_)
            ));
            if matches!(ev, CaptureEvent::BrowserStreamFailed { guid, .. } if guid == "G-MISS") {
                saw_failed = true;
            }
        }
        assert!(saw_failed, "missing staging file must emit BrowserStreamFailed");
    }

    #[tokio::test]
    async fn resolve_proxy_endpoint_reuses_live_socks_relay_on_matching_upstream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/relay-reuse");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let mut req = CaptureSessionRequest::new("https://example.com/a.zip");
        req.route = RouteSpec {
            route_id: "socks-1".into(),
            label: "SOCKS5".into(),
            proxy_url: Some("socks5h://alice:secret@127.0.0.1:9".into()),
            redacted_url: "socks5h://***@127.0.0.1:9".into(),
            is_direct: false,
            scheme: "socks5h".into(),
            host: "127.0.0.1".into(),
            port: 9,
            username: "alice".into(),
            password: "secret".into(),
            local_address: None,
        };

        let (sig1, relay1, up1) = mgr.resolve_proxy_endpoint(&req).await.unwrap();
        assert!(relay1.is_some(), "initial resolution spawns a relay");
        {
            let mut inner = mgr.shared.inner.lock();
            inner.pid = Some(999999);
            inner.cdp = Some(cdp.clone());
            inner.relay = relay1;
            inner.active_proxy_sig = sig1.clone();
            inner.active_upstream_proxy_sig = up1.clone();
        }

        // Second request with identical upstream proxy MUST reuse existing relay without spawning a new one
        let (sig2, relay2, up2) = mgr.resolve_proxy_endpoint(&req).await.unwrap();
        assert!(relay2.is_none(), "matching upstream proxy must reuse existing relay");
        assert_eq!(sig2, sig1);
        assert_eq!(up2, up1);

        // Changing upstream password MUST spawn a fresh relay
        let mut req_diff = req.clone();
        req_diff.route.password = "other".into();
        let (sig3, relay3, up3) = mgr.resolve_proxy_endpoint(&req_diff).await.unwrap();
        assert!(relay3.is_some(), "different upstream proxy must spawn a new relay");
        assert_ne!(sig3, sig1);
        assert_ne!(up3, up1);

        // Clean up test state without sending signal to fake PID
        mgr.shared.inner.lock().pid = None;
        mgr.terminate_proc(None).await;
        cdp.close().await;
    }

    #[tokio::test]
    async fn cleanup_stale_proc_clears_closed_cdp_and_ephemeral_profile_before_relaunch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/stale-clean");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        cdp.close().await;

        let dir = tempfile::tempdir().unwrap();
        let ep = dir.path().join("profile-session-55555");
        fs::create_dir_all(&ep).unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp);
            inner.ephemeral_profile_dir = Some(ep.clone());
        }
        assert!(!mgr.is_running());

        mgr.cleanup_stale_proc_if_any().await;
        let inner = mgr.shared.inner.lock();
        assert!(inner.cdp.is_none());
        assert!(inner.pid.is_none());
        assert!(inner.child.is_none());
        assert!(inner.ephemeral_profile_dir.is_none());
        assert!(!ep.exists(), "stale ephemeral profile dir must be removed before relaunch");
    }

    #[tokio::test]
    async fn download_will_begin_cancels_when_session_changes_during_cookie_export_and_dedups_completed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let canceled_guids = Arc::new(Mutex::new(Vec::<String>::new()));
        let cg_srv = canceled_guids.clone();
        let cookies_entered = Arc::new(Notify::new());
        let ce_srv = cookies_entered.clone();
        let release_cookies = Arc::new(Notify::new());
        let rc_srv = release_cookies.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.getCookies" {
                    ce_srv.notify_one();
                    rc_srv.notified().await;
                    let resp = json!({ "id": id, "result": { "cookies": [] } });
                    ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                } else {
                    if method == "Browser.cancelDownload"
                        && let Some(g) = req["params"]["guid"].as_str()
                    {
                        cg_srv.lock().push(g.to_string());
                    }
                    let resp = json!({ "id": id, "result": {} });
                    ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/dl-race");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.cancel_gen = 0;
            inner.primary_target_id = "MAIN-1".into();
            inner.context.orig_url = "https://1fichier.com/?abc".into();
        }

        let mgr_task = mgr.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .on_download_will_begin(&json!({
                    "guid": "G-STALE",
                    "frameId": "MAIN-1",
                    "url": "https://a-12.1fichier.com/c999",
                    "suggestedFilename": "stale.zip"
                }))
                .await;
        });

        // Wait until cookie export is in flight, then cancel (bumping session_seq & cancel_gen)
        cookies_entered.notified().await;
        mgr.cancel().await;
        release_cookies.notify_one();
        handle.await.unwrap();

        assert!(
            canceled_guids.lock().contains(&"G-STALE".to_string()),
            "stale download must be cancelled via Browser.cancelDownload"
        );
        assert!(!mgr.shared.inner.lock().live_downloads.contains_key("G-STALE"));
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CaptureEvent::BrowserStreamStarted { .. }),
                "stale download must never emit BrowserStreamStarted"
            );
        }

        // Duplicate "completed" progress notifications must only spawn a single finalizer
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let file_p = staging.join("dup.bin");
        fs::write(&file_p, b"hello").unwrap();

        let (tx2, mut rx2) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx2);
            inner.staging_dir = staging.clone();
            inner.session_seq = 7;
            inner.live_downloads.insert(
                "G-DUP".into(),
                LiveBrowserDownload {
                    guid: "G-DUP".into(),
                    orig_url: "https://example.com/dup".into(),
                    url: "https://example.com/dup.bin".into(),
                    filename: "dup.bin".into(),
                    headers: HashMap::new(),
                    host_key: "example".into(),
                    route_id: "direct".into(),
                    part_path: file_p.clone(),
                    total_bytes: 5,
                    received_bytes: 5,
                    last_bytes: 5,
                    last_tick: Instant::now(),
                    ewma_bps: 5.0,
                    session_seq: 7,
                    cancelled: false,
                    completed: false,
                },
            );
        }
        let completed_ev = json!({
            "guid": "G-DUP",
            "state": "completed",
            "receivedBytes": 5,
            "totalBytes": 5,
            "filePath": file_p.to_string_lossy()
        });
        mgr.on_download_progress(&completed_ev).await;
        mgr.on_download_progress(&completed_ev).await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut finished_count = 0usize;
        let mut completed_count = 0usize;
        while let Ok(ev) = rx2.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamFinished { .. } => finished_count += 1,
                CaptureEvent::Completed(_) => completed_count += 1,
                _ => {}
            }
        }
        assert_eq!(finished_count, 1, "duplicate completed must emit BrowserStreamFinished once");
        assert_eq!(completed_count, 1, "duplicate completed must emit Completed once");
        cdp.close().await;
    }

    #[tokio::test]
    async fn fetch_request_paused_in_unwrap_mode_captures_magnet_before_ssrf_block() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let failed_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let fr_srv = failed_reqs.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Fetch.failRequest"
                    && let Some(rid) = req["params"]["requestId"].as_str()
                {
                    fr_srv.lock().push(rid.to_string());
                }
                let resp = match method {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into())).await.unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/fetch-magnet");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let magnet = "MAGNET:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=FetchMag";
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 10;
            inner.unwrap_mode = true;
            inner.context.orig_url = "https://short.example/go".into();
        }

        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "REQ-MAG-1",
                "resourceType": "Document",
                "request": { "url": magnet, "method": "GET", "headers": {} }
            }),
            None,
        )
        .await;

        assert!(failed_reqs.lock().contains(&"REQ-MAG-1".to_string()));
        let mut saw_unwrapped = false;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::UnwrappedUrl { url } = ev {
                assert_eq!(url, magnet);
                saw_unwrapped = true;
            }
        }
        assert!(
            saw_unwrapped,
            "on_fetch_request_paused in unwrap_mode must emit UnwrappedUrl for magnet: links"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn on_target_attached_and_fetch_allow_about_blank_srcdoc_and_block_dangerous_targets() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let closed_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let failed_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let continued_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let ct_srv = closed_targets.clone();
        let fr_srv = failed_reqs.clone();
        let cr_srv = continued_reqs.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                match method {
                    "Target.closeTarget" => {
                        if let Some(tid) = req["params"]["targetId"].as_str() {
                            ct_srv.lock().push(tid.to_string());
                        }
                    }
                    "Fetch.failRequest" => {
                        if let Some(rid) = req["params"]["requestId"].as_str() {
                            fr_srv.lock().push(rid.to_string());
                        }
                    }
                    "Fetch.continueRequest" => {
                        if let Some(rid) = req["params"]["requestId"].as_str() {
                            cr_srv.lock().push(rid.to_string());
                        }
                    }
                    _ => {}
                }
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into())).await.unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/about-blank");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.primary_target_id = "MAIN-1".into();
            inner.context.orig_url = "https://host.example/file".into();
        }

        // Legitimate newly opened secondary tabs (`about:blank`, `about:srcdoc`) MUST be allowed
        for (tid, sid, url) in [
            ("TAB-BLANK", "SID-BLANK", "about:blank"),
            ("TAB-BLANK-UPPER", "SID-BLANK-UPPER", "ABOUT:BLANK"),
            ("TAB-SRCDOC", "SID-SRCDOC", "about:srcdoc"),
            ("TAB-SRCDOC-FRAG", "SID-SRCDOC-FRAG", "about:srcdoc#frame"),
        ] {
            mgr.on_target_attached(&json!({
                "sessionId": sid,
                "targetInfo": { "type": "page", "targetId": tid, "url": url }
            }))
            .await;
            let inner = mgr.shared.inner.lock();
            assert!(
                inner.allowed_page_targets.contains(tid),
                "{url} secondary tab must be allowed, not killed"
            );
            assert_eq!(
                inner.allowed_target_sessions.get(tid).map(String::as_str),
                Some(sid)
            );
        }

        // Dangerous schemes and internal SSRF targets MUST still be killed
        for (tid, sid, url) in [
            ("TAB-DATA", "SID-DATA", "data:text/html,<script>1</script>"),
            ("TAB-BLOB", "SID-BLOB", "blob:https://host.example/abc-123"),
            ("TAB-JS", "SID-JS", "javascript:alert(1)"),
            ("TAB-LOOPBACK", "SID-LOOPBACK", "http://127.0.0.1/admin"),
        ] {
            mgr.on_target_attached(&json!({
                "sessionId": sid,
                "targetInfo": { "type": "page", "targetId": tid, "url": url }
            }))
            .await;
            assert!(
                !mgr.shared.inner.lock().allowed_page_targets.contains(tid),
                "{url} must NOT be allowed"
            );
        }

        // on_fetch_request_paused must allow about:blank & about:srcdoc while blocking 127.0.0.1
        for (rid, url) in [
            ("REQ-BLANK", "about:blank"),
            ("REQ-SRCDOC", "about:srcdoc"),
            ("REQ-LOOPBACK", "http://127.0.0.1/secret"),
        ] {
            mgr.on_fetch_request_paused(
                &json!({
                    "requestId": rid,
                    "resourceType": "Document",
                    "request": { "url": url, "method": "GET", "headers": {} }
                }),
                None,
            )
            .await;
        }

        tokio::time::sleep(Duration::from_millis(80)).await;

        let closed = closed_targets.lock().clone();
        for safe_tid in ["TAB-BLANK", "TAB-BLANK-UPPER", "TAB-SRCDOC", "TAB-SRCDOC-FRAG"] {
            assert!(
                !closed.contains(&safe_tid.to_string()),
                "safe blank tab {safe_tid} must NEVER be closed; closed={closed:?}"
            );
        }
        for bad_tid in ["TAB-DATA", "TAB-BLOB", "TAB-JS", "TAB-LOOPBACK"] {
            assert!(
                closed.contains(&bad_tid.to_string()),
                "dangerous target {bad_tid} must be closed via Target.closeTarget; closed={closed:?}"
            );
        }

        let failed = failed_reqs.lock().clone();
        let continued = continued_reqs.lock().clone();
        assert!(continued.contains(&"REQ-BLANK".to_string()));
        assert!(continued.contains(&"REQ-SRCDOC".to_string()));
        assert!(!failed.contains(&"REQ-BLANK".to_string()));
        assert!(!failed.contains(&"REQ-SRCDOC".to_string()));
        assert!(failed.contains(&"REQ-LOOPBACK".to_string()));

        cdp.close().await;
    }

    #[tokio::test]
    async fn finalize_completed_browser_stream_emits_nothing_after_cancel_or_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let existing_file = staging.join("ok.bin");
        fs::write(&existing_file, b"payload-bytes").unwrap();
        let missing_file = staging.join("missing.bin");

        let make_dl = |guid: &str, part_path: PathBuf| LiveBrowserDownload {
            guid: guid.into(),
            orig_url: "https://example.com/a".into(),
            url: "https://example.com/a.bin".into(),
            filename: "a.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path,
            total_bytes: 13,
            received_bytes: 13,
            last_bytes: 13,
            last_tick: Instant::now(),
            ewma_bps: 13.0,
            session_seq: 11,
            cancelled: false,
            completed: true,
        };

        // 1. After cancel() drains live_downloads, BOTH success & failure finalizers emit nothing
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let dl_ok = make_dl("G-CANCEL-OK", existing_file.clone());
        let dl_miss = make_dl("G-CANCEL-MISS", missing_file.clone());
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 11;
            inner.live_downloads.insert(dl_ok.guid.clone(), dl_ok.clone());
            inner
                .live_downloads
                .insert(dl_miss.guid.clone(), dl_miss.clone());
        }
        mgr.cancel().await;
        // Re-create existing_file (cancel unlinked it) so we specifically exercise the success branch
        fs::write(&existing_file, b"payload-bytes").unwrap();
        while rx.try_recv().is_ok() {}

        mgr.finalize_completed_browser_stream(dl_ok, staging.clone())
            .await;
        mgr.finalize_completed_browser_stream(dl_miss, staging.clone())
            .await;
        assert!(
            rx.try_recv().is_err(),
            "finalize_completed_browser_stream must emit NOTHING after cancel() drained live_downloads"
        );

        // 2. When shut_down == true, BOTH success & failure finalizers emit nothing even if entry existed
        let mgr2 = CaptureSessionManager::new();
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let dl_sd_ok = make_dl("G-SD-OK", existing_file.clone());
        let dl_sd_miss = make_dl("G-SD-MISS", missing_file.clone());
        {
            let mut inner = mgr2.shared.inner.lock();
            inner.event_tx = Some(tx2);
            inner.staging_dir = staging.clone();
            inner.session_seq = 12;
            inner.shut_down = true;
            inner
                .live_downloads
                .insert(dl_sd_ok.guid.clone(), dl_sd_ok.clone());
            inner
                .live_downloads
                .insert(dl_sd_miss.guid.clone(), dl_sd_miss.clone());
        }
        mgr2.finalize_completed_browser_stream(dl_sd_ok, staging.clone())
            .await;
        mgr2.finalize_completed_browser_stream(dl_sd_miss, staging)
            .await;
        assert!(
            rx2.try_recv().is_err(),
            "finalize_completed_browser_stream must emit NOTHING when shut_down is true"
        );
    }

    #[tokio::test]
    async fn finish_unwrap_preserves_unwrap_mode_on_blocked_url_and_rechecks_session_after_cookie_export() {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 5;
            inner.unwrap_mode = true;
            inner.context.orig_url = "https://short.example/go".into();
        }

        for blocked in [
            "file://attacker.com/share/a.zip",
            "ftp://evil.com/a.zip",
            "data:text/html,<a href=\"https://example.com/\">",
            "javascript://example.com/%0aalert(1)",
            "http://127.0.0.1:8080/secret",
        ] {
            mgr.finish_unwrap(blocked).await;
            assert!(
                mgr.shared.inner.lock().unwrap_mode,
                "finish_unwrap must keep unwrap_mode == true after rejecting {blocked}"
            );
            assert!(
                rx.try_recv().is_err(),
                "finish_unwrap must emit nothing after rejecting {blocked}"
            );
        }

        // Even with a loopback orig_url, file:///etc/passwd must be rejected and preserve unwrap_mode
        mgr.shared.inner.lock().context.orig_url = "http://127.0.0.1:8080/page".into();
        mgr.finish_unwrap("file:///etc/passwd").await;
        assert!(mgr.shared.inner.lock().unwrap_mode);
        assert!(rx.try_recv().is_err());

        // Restore remote origin and verify cancel() racing export_cookies_persist() suppresses UnwrappedUrl
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cookies_entered = Arc::new(Notify::new());
        let ce_srv = cookies_entered.clone();
        let release_cookies = Arc::new(Notify::new());
        let rc_srv = release_cookies.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.getCookies" {
                    ce_srv.notify_one();
                    rc_srv.notified().await;
                    let resp = json!({ "id": id, "result": { "cookies": [] } });
                    ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                } else {
                    let resp = json!({ "id": id, "result": {} });
                    ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/unwrap-race");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.context.orig_url = "https://short.example/go".into();
            inner.unwrap_mode = true;
            inner.session_seq = 6;
        }

        let mgr_task = mgr.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .finish_unwrap("https://cdn.example.com/final.zip")
                .await;
        });

        cookies_entered.notified().await;
        mgr.cancel().await;
        while rx.try_recv().is_ok() {}
        release_cookies.notify_one();
        handle.await.unwrap();

        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CaptureEvent::UnwrappedUrl { .. }),
                "stale finish_unwrap must NOT emit UnwrappedUrl after session_seq changed"
            );
        }
        cdp.close().await;
    }

    #[tokio::test]
    async fn has_active_stream_and_terminate_proc_preserve_finalizing_completed_download() {
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let done_path = staging.join("finalizing.bin");
        let partial_path = staging.join("partial.bin");
        fs::write(&done_path, b"completed-bytes").unwrap();
        fs::write(&partial_path, b"partial").unwrap();

        let dl_done = LiveBrowserDownload {
            guid: "G-FINALIZING".into(),
            orig_url: "https://example.com/done".into(),
            url: "https://example.com/done.bin".into(),
            filename: "done.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path: done_path.clone(),
            total_bytes: 15,
            received_bytes: 15,
            last_bytes: 15,
            last_tick: Instant::now(),
            ewma_bps: 15.0,
            session_seq: 20,
            cancelled: false,
            completed: true,
        };
        let dl_partial = LiveBrowserDownload {
            guid: "G-PARTIAL".into(),
            orig_url: "https://example.com/part".into(),
            url: "https://example.com/part.bin".into(),
            filename: "part.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path: partial_path.clone(),
            total_bytes: 100,
            received_bytes: 7,
            last_bytes: 7,
            last_tick: Instant::now(),
            ewma_bps: 7.0,
            session_seq: 20,
            cancelled: false,
            completed: false,
        };

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 20;
            inner.live_downloads.insert(dl_done.guid.clone(), dl_done.clone());
        }

        // Completed download still awaiting finalization MUST count as an active stream
        assert!(
            mgr.has_active_stream(),
            "has_active_stream() must remain true while a completed download is still finalizing"
        );

        // Non-forced close(false) must NOT tear down or unlink the finalizing download
        mgr.close(false).await;
        assert!(mgr.shared.inner.lock().live_downloads.contains_key("G-FINALIZING"));
        assert!(done_path.is_file(), "close(false) must not delete finalizing file");

        // terminate_proc() when !shut_down must drain/unlink incomplete entries while preserving completed ones
        mgr.shared
            .inner
            .lock()
            .live_downloads
            .insert(dl_partial.guid.clone(), dl_partial);
        mgr.terminate_proc(None).await;
        assert!(
            mgr.shared.inner.lock().live_downloads.contains_key("G-FINALIZING"),
            "terminate_proc(!shut_down) must preserve completed download awaiting finalization"
        );
        assert!(
            !mgr.shared.inner.lock().live_downloads.contains_key("G-PARTIAL"),
            "terminate_proc(!shut_down) must drain incomplete downloads"
        );
        assert!(done_path.is_file(), "completed staging file must remain intact on disk");
        assert!(!partial_path.exists(), "incomplete staging file must be unlinked");

        // Finalizer completes cleanly, emits both events, and clears has_active_stream()
        mgr.finalize_completed_browser_stream(dl_done, staging).await;
        assert!(!mgr.has_active_stream());
        assert!(mgr.shared.inner.lock().live_downloads.is_empty());

        let mut saw_finished = false;
        let mut saw_completed = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamFinished { guid, .. } if guid == "G-FINALIZING" => {
                    saw_finished = true;
                }
                CaptureEvent::Completed(res) if res.filename == "done.bin" => {
                    saw_completed = true;
                }
                _ => {}
            }
        }
        assert!(saw_finished, "expected BrowserStreamFinished");
        assert!(saw_completed, "expected Completed");
    }

    #[tokio::test]
    async fn on_ws_disconnect_retains_completed_download_for_finalizer_and_fails_incomplete() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/ws-disc-race");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let done_path = staging.join("finished.bin");
        let inc_path = staging.join("incomplete.bin");
        fs::write(&done_path, b"ready-payload").unwrap();
        let expected_done_path = fs::canonicalize(&done_path).unwrap();
        fs::write(&inc_path, b"half").unwrap();

        let dl_done = LiveBrowserDownload {
            guid: "G-DONE".into(),
            orig_url: "https://example.com/finished".into(),
            url: "https://example.com/finished.bin".into(),
            filename: "finished.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path: done_path.clone(),
            total_bytes: 13,
            received_bytes: 13,
            last_bytes: 13,
            last_tick: Instant::now(),
            ewma_bps: 13.0,
            session_seq: 21,
            cancelled: false,
            completed: true,
        };
        let dl_inc = LiveBrowserDownload {
            guid: "G-INC".into(),
            orig_url: "https://example.com/inc".into(),
            url: "https://example.com/inc.bin".into(),
            filename: "inc.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path: inc_path.clone(),
            total_bytes: 1000,
            received_bytes: 4,
            last_bytes: 4,
            last_tick: Instant::now(),
            ewma_bps: 4.0,
            session_seq: 21,
            cancelled: false,
            completed: false,
        };

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 21;
            inner.live_downloads.insert(dl_done.guid.clone(), dl_done.clone());
            inner.live_downloads.insert(dl_inc.guid.clone(), dl_inc);
        }

        // Browser disconnects immediately after reporting state="completed" on G-DONE
        mgr.on_ws_disconnect(&cdp).await;

        let mut failed_guids = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::BrowserStreamFailed { guid, .. } = ev {
                failed_guids.push(guid);
            }
        }
        assert_eq!(
            failed_guids,
            vec!["G-INC".to_string()],
            "on_ws_disconnect must fail only incomplete downloads"
        );
        assert!(!inc_path.exists(), "incomplete staging file must be cleaned up");
        assert!(done_path.is_file(), "completed staging file must survive on_ws_disconnect");
        assert!(
            mgr.shared.inner.lock().live_downloads.contains_key("G-DONE"),
            "completed download must remain in live_downloads for finalizer"
        );

        // Finalizer now runs after disconnect and MUST emit BrowserStreamFinished + Completed
        mgr.finalize_completed_browser_stream(dl_done, staging).await;

        let mut saw_finished = false;
        let mut saw_completed = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamFinished { guid, staging_path, .. }
                    if guid == "G-DONE" =>
                {
                    assert_eq!(staging_path, expected_done_path);
                    saw_finished = true;
                }
                CaptureEvent::Completed(res) if res.filename == "finished.bin" => {
                    assert_eq!(
                        res.downloaded_file.as_deref(),
                        Some(expected_done_path.as_path())
                    );
                    saw_completed = true;
                }
                CaptureEvent::BrowserStreamFailed { guid, .. } => {
                    panic!("unexpected BrowserStreamFailed for {guid}");
                }
                _ => {}
            }
        }
        assert!(saw_finished, "finalizer must emit BrowserStreamFinished after ws disconnect");
        assert!(saw_completed, "finalizer must emit Completed after ws disconnect");
        assert!(!mgr.has_active_stream());
    }

    #[tokio::test]
    async fn download_will_begin_cancels_when_cdp_changes_or_closes_during_cookie_export() {
        // Case 1: inner.cdp is replaced with a different live connection while session_seq & cancel_gen stay unchanged
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port1 = listener1.local_addr().unwrap().port();
        let canceled_guids = Arc::new(Mutex::new(Vec::<String>::new()));
        let cg_srv = canceled_guids.clone();
        let cookies_entered = Arc::new(Notify::new());
        let ce_srv = cookies_entered.clone();
        let release_cookies = Arc::new(Notify::new());
        let rc_srv = release_cookies.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener1.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.getCookies" {
                    ce_srv.notify_one();
                    rc_srv.notified().await;
                    let resp = json!({ "id": id, "result": { "cookies": [] } });
                    ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                } else {
                    if method == "Browser.cancelDownload"
                        && let Some(g) = req["params"]["guid"].as_str()
                    {
                        cg_srv.lock().push(g.to_string());
                    }
                    let resp = json!({ "id": id, "result": {} });
                    ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                }
            }
        });

        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener2.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into())).await.unwrap();
            }
        });

        let cdp1 = CdpClient::connect(
            &format!("ws://127.0.0.1:{port1}/devtools/browser/swap-1"),
            Some(port1),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let cdp2 = CdpClient::connect(
            &format!("ws://127.0.0.1:{port2}/devtools/browser/swap-2"),
            Some(port2),
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp1.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 30;
            inner.cancel_gen = 4;
            inner.primary_target_id = "MAIN-SWAP".into();
            inner.context.orig_url = "https://1fichier.com/?swap".into();
        }

        let mgr_task = mgr.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .on_download_will_begin(&json!({
                    "guid": "G-CDP-SWAP",
                    "frameId": "MAIN-SWAP",
                    "url": "https://a-12.1fichier.com/swap-file",
                    "suggestedFilename": "swap.zip"
                }))
                .await;
        });

        cookies_entered.notified().await;
        // Swap inner.cdp without touching session_seq or cancel_gen
        mgr.shared.inner.lock().cdp = Some(cdp2.clone());
        release_cookies.notify_one();
        handle.await.unwrap();

        assert!(
            canceled_guids.lock().contains(&"G-CDP-SWAP".to_string()),
            "download must be cancelled on original CDP when inner.cdp changed during cookie export"
        );
        assert!(
            !mgr.shared.inner.lock().live_downloads.contains_key("G-CDP-SWAP"),
            "live_downloads must NOT insert download after CDP connection changed"
        );
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CaptureEvent::BrowserStreamStarted { .. }),
                "changed CDP must never emit BrowserStreamStarted"
            );
        }

        // Case 2: inner.cdp closes while export_cookies_persist() is in flight (session_seq & cancel_gen unchanged)
        let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port3 = listener3.local_addr().unwrap().port();
        let cookies_entered3 = Arc::new(Notify::new());
        let ce3 = cookies_entered3.clone();
        let release_cookies3 = Arc::new(Notify::new());
        let rc3 = release_cookies3.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener3.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.getCookies" {
                    ce3.notify_one();
                    rc3.notified().await;
                    let resp = json!({ "id": id, "result": { "cookies": [] } });
                    let _ = ws.send(Message::Text(resp.to_string().into())).await;
                }
            }
        });

        let cdp3 = CdpClient::connect(
            &format!("ws://127.0.0.1:{port3}/devtools/browser/closed-3"),
            Some(port3),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp3.clone());
            inner.session_seq = 31;
            inner.cancel_gen = 5;
        }

        let mgr_task2 = mgr.clone();
        let handle2 = tokio::spawn(async move {
            mgr_task2
                .on_download_will_begin(&json!({
                    "guid": "G-CDP-CLOSED",
                    "frameId": "MAIN-SWAP",
                    "url": "https://a-12.1fichier.com/closed-file",
                    "suggestedFilename": "closed.zip"
                }))
                .await;
        });

        cookies_entered3.notified().await;
        // Close cdp3 while keeping inner.cdp = Some(cdp3) and session_seq / cancel_gen unchanged
        cdp3.close().await;
        release_cookies3.notify_one();
        handle2.await.unwrap();

        assert!(
            !mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-CDP-CLOSED"),
            "live_downloads must NOT insert download when CDP connection closed during cookie export"
        );
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CaptureEvent::BrowserStreamStarted { .. }),
                "closed CDP must never emit BrowserStreamStarted"
            );
        }

        cdp1.close().await;
        cdp2.close().await;
    }

    #[tokio::test]
    async fn finalize_completed_browser_stream_old_session_does_not_clobber_newer_session_activity() {
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let ok_path = staging.join("old-session-ok.bin");
        fs::write(&ok_path, b"old-session-bytes").unwrap();
        let expected_ok_path = fs::canonicalize(&ok_path).unwrap();
        let missing_path = staging.join("old-session-missing.bin");

        let make_old_dl = |guid: &str, part_path: PathBuf, session_seq: u64| LiveBrowserDownload {
            guid: guid.into(),
            orig_url: "https://old.example/file".into(),
            url: "https://old.example/file.bin".into(),
            filename: "old.bin".into(),
            headers: HashMap::new(),
            host_key: "old".into(),
            route_id: "direct".into(),
            part_path,
            total_bytes: 17,
            received_bytes: 17,
            last_bytes: 17,
            last_tick: Instant::now(),
            ewma_bps: 17.0,
            session_seq,
            cancelled: false,
            completed: true,
        };

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let dl_ok = make_old_dl("G-OLD-OK", ok_path.clone(), 1);
        let dl_miss = make_old_dl("G-OLD-MISS", missing_path, 1);
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            // Newer capture session (seq 2) is already active
            inner.session_seq = 2;
            inner.live_downloads.insert(dl_ok.guid.clone(), dl_ok.clone());
        }
        mgr.emit_activity(
            true,
            "human_gate",
            "https://newer.example/challenge",
            0,
            0,
            Some(true),
        );
        while rx.try_recv().is_ok() {}

        // 1. Success branch for older session (seq 1) must NOT emit idle activity or clobber seq 2 banner
        mgr.finalize_completed_browser_stream(dl_ok, staging.clone())
            .await;

        let mut saw_finished = false;
        let mut saw_completed = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamFinished {
                    guid, staging_path, ..
                } if guid == "G-OLD-OK" => {
                    assert_eq!(staging_path, expected_ok_path);
                    saw_finished = true;
                }
                CaptureEvent::Completed(res) if res.filename == "old.bin" => {
                    assert_eq!(
                        res.downloaded_file.as_deref(),
                        Some(expected_ok_path.as_path())
                    );
                    saw_completed = true;
                }
                CaptureEvent::Activity(act) => {
                    panic!("older session finalizer must NOT emit Activity({act:?}) for newer session");
                }
                _ => {}
            }
        }
        assert!(saw_finished);
        assert!(saw_completed);
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "human_gate");
            assert_eq!(inner.last_activity.host, "newer.example");
        }

        // 2. Missing-file failure branch for older session (seq 1) must ALSO preserve seq 2 activity
        mgr.shared
            .inner
            .lock()
            .live_downloads
            .insert(dl_miss.guid.clone(), dl_miss.clone());
        mgr.finalize_completed_browser_stream(dl_miss, staging.clone())
            .await;

        let mut saw_failed = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamFailed { guid, .. } if guid == "G-OLD-MISS" => {
                    saw_failed = true;
                }
                CaptureEvent::Activity(act) => {
                    panic!(
                        "older session missing-file finalizer must NOT emit Activity({act:?}) for newer session"
                    );
                }
                _ => {}
            }
        }
        assert!(saw_failed);
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "human_gate");
        }

        // 3. Sanity: finalizing a download belonging to the CURRENT session (seq 2) DOES emit idle
        let dl_cur = make_old_dl("G-CUR-OK", ok_path, 2);
        mgr.shared
            .inner
            .lock()
            .live_downloads
            .insert(dl_cur.guid.clone(), dl_cur.clone());
        mgr.finalize_completed_browser_stream(dl_cur, staging).await;

        let mut saw_idle = false;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::Activity(act) = ev
                && !act.active
                && act.state == "idle"
            {
                saw_idle = true;
            }
        }
        assert!(saw_idle, "current-session finalizer must still emit idle when no streams remain");
    }

    #[tokio::test]
    async fn stale_on_ws_disconnect_and_terminate_proc_leave_booting_session_untouched_when_cdp_none()
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/stale-session-1");
        let old_cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        old_cdp.close().await;

        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let s2_part = staging.join("session2.part");
        fs::write(&s2_part, b"in-flight").unwrap();

        let relay = LocalSocksHttpRelay::start(
            "127.0.0.1".into(),
            9,
            "s2-user".into(),
            "s2-pass".into(),
        )
        .await
        .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            // Session 2 is booting: inner.cdp is still None, while relay/auth/visibility/activity are live
            inner.cdp = None;
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 2;
            inner.relay = Some(relay);
            inner.active_upstream_proxy_sig = Some("upstream-sig-s2".into());
            inner.proxy_auth = ("proxy-u".into(), "proxy-p".into());
            inner.window_hidden = true;
            inner.headless_mode = true;
            inner.live_downloads.insert(
                "G-S2".into(),
                LiveBrowserDownload {
                    guid: "G-S2".into(),
                    orig_url: "https://session2.example/file".into(),
                    url: "https://session2.example/file.bin".into(),
                    filename: "file.bin".into(),
                    headers: HashMap::new(),
                    host_key: "session2".into(),
                    route_id: "socks-s2".into(),
                    part_path: s2_part.clone(),
                    total_bytes: 100,
                    received_bytes: 9,
                    last_bytes: 9,
                    last_tick: Instant::now(),
                    ewma_bps: 9.0,
                    session_seq: 2,
                    cancelled: false,
                    completed: false,
                },
            );
        }
        mgr.emit_activity(
            true,
            "probing",
            "https://session2.example/file",
            0,
            0,
            Some(false),
        );
        while rx.try_recv().is_ok() {}

        let assert_session2_intact = |stage: &str| {
            let inner = mgr.shared.inner.lock();
            assert!(inner.cdp.is_none(), "{stage}: cdp must remain None");
            assert!(inner.relay.is_some(), "{stage}: live relay must stay intact");
            assert_eq!(
                inner.active_upstream_proxy_sig.as_deref(),
                Some("upstream-sig-s2"),
                "{stage}: upstream proxy sig must stay intact"
            );
            assert_eq!(
                inner.proxy_auth,
                ("proxy-u".to_string(), "proxy-p".to_string()),
                "{stage}: proxy_auth must stay intact"
            );
            assert!(inner.window_hidden, "{stage}: window_hidden must stay true");
            assert!(inner.headless_mode, "{stage}: headless_mode must stay true");
            assert!(inner.last_activity.active, "{stage}: last_activity must stay active");
            assert_eq!(inner.last_activity.state, "probing");
            assert_eq!(inner.last_activity.host, "session2.example");
            assert!(
                inner.live_downloads.contains_key("G-S2"),
                "{stage}: live_downloads must stay intact"
            );
            assert!(s2_part.is_file(), "{stage}: staging file must stay on disk");
        };

        // 1. Stale Session 1 on_ws_disconnect while Session 2 is booting (inner.cdp == None)
        mgr.on_ws_disconnect(&old_cdp).await;
        assert!(
            rx.try_recv().is_err(),
            "stale on_ws_disconnect must emit NO events while inner.cdp is None"
        );
        assert_session2_intact("after stale on_ws_disconnect");

        // 2. Direct stale terminate_proc(Some(&old_cdp)) while inner.cdp == None
        mgr.terminate_proc(Some(&old_cdp)).await;
        assert!(
            rx.try_recv().is_err(),
            "stale terminate_proc(Some(&old_cdp)) must emit NO events while inner.cdp is None"
        );
        assert_session2_intact("after stale terminate_proc");

        // Clean up relay & test state
        mgr.terminate_proc(None).await;
    }

    #[tokio::test]
    async fn resolve_proxy_endpoint_maps_socks4_and_socks4a_to_socks4() {
        let mgr = CaptureSessionManager::new();
        for (scheme, host, port, expected_server) in [
            ("socks4", "127.0.0.1", 1080, "socks4://127.0.0.1:1080"),
            ("socks4a", "127.0.0.1", 1080, "socks4://127.0.0.1:1080"),
            ("SOCKS4A", "::1", 1080, "socks4://[::1]:1080"),
            ("socks5", "127.0.0.1", 1080, "socks5://127.0.0.1:1080"),
            ("https", "127.0.0.1", 8443, "https://127.0.0.1:8443"),
            ("http", "127.0.0.1", 8080, "http://127.0.0.1:8080"),
        ] {
            let mut req = CaptureSessionRequest::new("https://example.com/file.bin");
            req.route = RouteSpec {
                route_id: format!("route-{scheme}"),
                label: scheme.into(),
                proxy_url: Some(format!("{scheme}://{host}:{port}")),
                redacted_url: format!("{scheme}://{host}:{port}"),
                is_direct: false,
                scheme: scheme.into(),
                host: host.into(),
                port,
                username: String::new(),
                password: String::new(),
                local_address: None,
            };
            let (sig, relay, upstream_sig) = mgr.resolve_proxy_endpoint(&req).await.unwrap();
            assert_eq!(
                sig.0, expected_server,
                "scheme={scheme} must map to {expected_server}, got {}",
                sig.0
            );
            assert!(relay.is_none());
            assert!(upstream_sig.is_none());
        }
    }

    #[tokio::test]
    async fn resolve_proxy_endpoint_recovers_proxy_url_fails_closed_and_strips_ipv6_brackets() {
        let mgr = CaptureSessionManager::new();

        // (a) !is_direct with port == 0 and valid http://proxy.example:80 proxy_url recovers cleanly
        let mut req_recover = CaptureSessionRequest::new("https://example.com/file.bin");
        req_recover.route = RouteSpec {
            route_id: "proxy-default-port".into(),
            label: "proxy.example:0".into(),
            proxy_url: Some("http://u%3A1:p%402@proxy.example:80".into()),
            redacted_url: "http://proxy.example:80".into(),
            is_direct: false,
            scheme: "http".into(),
            host: "proxy.example".into(),
            port: 0,
            username: String::new(),
            password: String::new(),
            local_address: None,
        };
        let (sig, relay, upstream_sig) = mgr.resolve_proxy_endpoint(&req_recover).await.unwrap();
        assert_eq!(sig.0, "http://proxy.example:80");
        assert_eq!(sig.1, "u:1");
        assert_eq!(sig.2, "p@2");
        assert!(relay.is_none());
        assert!(upstream_sig.is_none());

        // (a2) !is_direct with empty host/port/scheme recovers from normalized default-port URL too
        let mut req_recover_https = CaptureSessionRequest::new("https://example.com/file.bin");
        req_recover_https.route = RouteSpec {
            route_id: "proxy-https-default".into(),
            label: "proxy".into(),
            proxy_url: Some("https://proxy.example/".into()),
            redacted_url: "https://proxy.example/".into(),
            is_direct: false,
            scheme: String::new(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            local_address: None,
        };
        let (sig_https, _, _) = mgr.resolve_proxy_endpoint(&req_recover_https).await.unwrap();
        assert_eq!(sig_https.0, "https://proxy.example:443");

        // (b) !is_direct with missing host/port and no/invalid proxy_url MUST fail closed (never direct!)
        for bad_proxy_url in [
            None,
            Some(""),
            Some("://not-a-url"),
            Some("ftp://proxy.example:21"),
            Some("http://proxy.example:0"),
            Some("socks5h://proxy.example"),
        ] {
            let mut req_bad = CaptureSessionRequest::new("https://example.com/file.bin");
            req_bad.route = RouteSpec {
                route_id: "proxy-broken".into(),
                label: "broken".into(),
                proxy_url: bad_proxy_url.map(str::to_string),
                redacted_url: String::new(),
                is_direct: false,
                scheme: "http".into(),
                host: String::new(),
                port: 0,
                username: String::new(),
                password: String::new(),
                local_address: None,
            };
            let Err(err) = mgr.resolve_proxy_endpoint(&req_bad).await else {
                panic!("expected fail-closed error for proxy_url={bad_proxy_url:?}");
            };
            assert!(
                matches!(err, CaptureError::Other(ref msg) if msg.contains("refusing direct fallback")),
                "expected fail-closed error for proxy_url={bad_proxy_url:?}, got {err:?}"
            );
        }

        // (c1) Bracketed IPv6 host without auth produces single-bracketed --proxy-server
        let mut req_v6 = CaptureSessionRequest::new("https://example.com/file.bin");
        req_v6.route = RouteSpec {
            route_id: "proxy-v6".into(),
            label: "[::1]:9050".into(),
            proxy_url: Some("socks5h://[::1]:9050".into()),
            redacted_url: "socks5h://[::1]:9050".into(),
            is_direct: false,
            scheme: "socks5h".into(),
            host: "[::1]".into(),
            port: 9050,
            username: String::new(),
            password: String::new(),
            local_address: None,
        };
        let (sig_v6, relay_v6, upstream_v6) = mgr.resolve_proxy_endpoint(&req_v6).await.unwrap();
        assert_eq!(sig_v6.0, "socks5://[::1]:9050");
        assert!(relay_v6.is_none());
        assert!(upstream_v6.is_none());

        // (c2) Bracketed IPv6 host with SOCKS5 auth strips brackets before LocalSocksHttpRelay::start
        let mut req_v6_auth = CaptureSessionRequest::new("https://example.com/file.bin");
        req_v6_auth.route = RouteSpec {
            route_id: "proxy-v6-auth".into(),
            label: "[::1]:9050".into(),
            proxy_url: Some("socks5h://u:p@[::1]:9050".into()),
            redacted_url: "socks5h://[::1]:9050".into(),
            is_direct: false,
            scheme: "socks5h".into(),
            host: "[::1]".into(),
            port: 9050,
            username: "u".into(),
            password: "p".into(),
            local_address: None,
        };
        let (sig_v6_auth, relay_v6_auth, upstream_v6_auth) =
            mgr.resolve_proxy_endpoint(&req_v6_auth).await.unwrap();
        assert!(sig_v6_auth.0.starts_with("http://127.0.0.1:"));
        assert!(relay_v6_auth.is_some());
        assert_eq!(
            upstream_v6_auth.as_deref(),
            Some(upstream_socks_relay_sig("::1", 9050, "u", "p").as_str()),
            "LocalSocksHttpRelay must receive unbracketed IPv6 host"
        );
        drop(relay_v6_auth);
    }

    #[tokio::test]
    async fn stale_promote_headless_to_visible_never_clobbers_newer_session_activity() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cookies_entered = Arc::new(Notify::new());
        let release_cookies = Arc::new(Notify::new());
        let ce = cookies_entered.clone();
        let rc = release_cookies.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                if let Ok(req) = serde_json::from_str::<Value>(&txt) {
                    let id = req.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    if method == "Storage.getCookies" {
                        ce.notify_one();
                        rc.notified().await;
                        let resp = json!({ "id": id, "result": { "cookies": [] } });
                        let _ = ws.send(Message::Text(resp.to_string().into())).await;
                        continue;
                    }
                    let resp = json!({ "id": id, "result": {} });
                    let _ = ws.send(Message::Text(resp.to_string().into())).await;
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/promote-race");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx1);
            inner.session_seq = 1;
            inner.cancel_gen = 0;
            inner.headless_mode = true;
            inner.window_hidden = true;
            inner.current_url = "https://old.example/file".into();
            inner.context.orig_url = "https://old.example/file".into();
            inner.active_request = Some(CaptureSessionRequest::new("https://old.example/file"));
        }

        let mgr_promote = mgr.clone();
        let promote_task = tokio::spawn(async move {
            mgr_promote.promote_headless_to_visible("human_gate").await
        });

        // Wait until stale promotion (seq 1) is paused inside export_cookies_persist()
        cookies_entered.notified().await;
        assert_eq!(mgr.shared.inner.lock().promoting_headless_seq, Some(1));

        // Concurrent promotion for the same session_seq must deduplicate and return false immediately
        assert!(!mgr.promote_headless_to_visible("human_gate").await);

        // Supersede Session 1 with an active Session 2 (bumping session_seq & swapping event_tx)
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.session_seq = 2;
            inner.promoting_headless_seq = None;
            inner.headless_mode = false;
            inner.window_hidden = false;
            inner.event_tx = Some(tx2);
            inner.current_url = "https://newer.example/challenge".into();
            inner.context.orig_url = "https://newer.example/challenge".into();
            inner.active_request =
                Some(CaptureSessionRequest::new("https://newer.example/challenge"));
        }
        mgr.emit_activity(
            true,
            "human_gate",
            "https://newer.example/challenge",
            0,
            0,
            Some(true),
        );
        while rx2.try_recv().is_ok() {}
        while rx1.try_recv().is_ok() {}

        // Resume stale Session 1 promotion; it must observe !still_same, return false,
        // and NEVER clobber Session 2's active last_activity or emit idle on tx2.
        release_cookies.notify_one();
        let promoted = promote_task.await.unwrap();
        assert!(!promoted);

        if let Ok(ev) = rx2.try_recv() {
            panic!("stale promote_headless_to_visible must NOT emit {ev:?} onto newer session channel");
        }
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.last_activity.active, "newer session last_activity must remain active");
            assert_eq!(inner.last_activity.state, "human_gate");
            assert_eq!(inner.last_activity.host, "newer.example");
            assert_eq!(inner.promoting_headless_seq, None);
        }

        // Case 2: cancel() must clear promoting_headless_seq alongside advancing session_seq.
        {
            let mut inner = mgr.shared.inner.lock();
            inner.promoting_headless_seq = Some(inner.session_seq);
            inner.cdp = None;
        }
        let seq_after_cancel = mgr.cancel().await;
        assert_eq!(seq_after_cancel, 3);
        assert_eq!(mgr.shared.inner.lock().promoting_headless_seq, None);
        while rx2.try_recv().is_ok() {}

        // Case 3: Stale promoting_headless_seq from an older seq must NOT suppress terminate_proc idle for current seq,
        // whereas matching promoting_headless_seq == Some(session_seq) MUST suppress terminate_proc idle.
        {
            let mut inner = mgr.shared.inner.lock();
            inner.promoting_headless_seq = Some(seq_after_cancel);
            inner.cdp = None;
        }
        mgr.terminate_proc(None).await;
        assert!(
            rx2.try_recv().is_err(),
            "terminate_proc must suppress idle when promoting_headless_seq matches session_seq"
        );
        {
            let mut inner = mgr.shared.inner.lock();
            inner.promoting_headless_seq = Some(seq_after_cancel - 1); // stale seq != session_seq
        }
        mgr.terminate_proc(None).await;
        let mut saw_idle_mismatch = false;
        while let Ok(ev) = rx2.try_recv() {
            if let CaptureEvent::Activity(act) = ev && !act.active && act.state == "idle" {
                saw_idle_mismatch = true;
            }
        }
        assert!(
            saw_idle_mismatch,
            "terminate_proc must emit idle when promoting_headless_seq belongs to an older session_seq"
        );

        // Case 4: A genuine same-session failure in open_url_internal (non-Cancelled, non-ShutDown)
        // MUST emit idle and clear promoting_headless_seq.
        let (tx3, mut rx3) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = None;
            inner.event_tx = Some(tx3);
            inner.session_seq = 4;
            inner.cancel_gen = 1;
            inner.promoting_headless_seq = None;
            inner.headless_mode = true;
            inner.window_hidden = true;
            // Disallowed scheme causes open_url_internal to fail with CaptureError::InvalidUrl
            // without spawning Chromium or bumping session_seq.
            inner.current_url = "ftp://blocked.example/file.bin".into();
            inner.context.orig_url = "ftp://blocked.example/file.bin".into();
            inner.active_request =
                Some(CaptureSessionRequest::new("ftp://blocked.example/file.bin"));
        }
        mgr.emit_activity(true, "probing", "https://valid.example/file", 0, 0, Some(false));
        while rx3.try_recv().is_ok() {}

        let promoted_fail = mgr.promote_headless_to_visible("human_gate").await;
        assert!(!promoted_fail);
        let mut saw_idle_fail = false;
        while let Ok(ev) = rx3.try_recv() {
            if let CaptureEvent::Activity(act) = ev && !act.active && act.state == "idle" {
                saw_idle_fail = true;
            }
        }
        assert!(saw_idle_fail, "same-session promotion failure must emit idle");
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "idle");
            assert_eq!(inner.promoting_headless_seq, None);
        }

        cdp.close().await;
    }

    #[tokio::test]
    async fn pre_spawn_errors_in_open_url_reset_last_activity_to_idle() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = CaptureSessionManager::new();

        // 1. Pre-spawn NoBrowserAvailable (empty command) AFTER emit_activity(true, "probing", ...)
        // must reset last_activity to idle and emit an idle CaptureEvent::Activity.
        let (tx1, mut rx1) = mpsc::unbounded_channel();
        let req1 = CaptureSessionRequest::new("https://example.com/file.bin");
        let empty_cmd_spec = CaptureBrowserSpec {
            id: "test-empty".into(),
            name: "Test Empty Browser".into(),
            short_name: "TestBrowser".into(),
            kind: CaptureBrowserKind::Native,
            available: true,
            path: String::new(),
            command: Vec::new(),
            flatpak_id: String::new(),
            recommended: false,
            active: true,
            note: String::new(),
        };
        let res1 = mgr
            .open_url_with_spec(
                req1,
                tx1,
                OpenUrlLaunchSpec {
                    my_cancel_gen: 0,
                    expected_session_seq: None,
                    initial_state: "probing",
                    browser_spec: empty_cmd_spec.clone(),
                    capture_root_override: Some(dir.path().to_path_buf()),
                    navigate_url_override: None,
                },
            )
            .await;
        assert!(
            matches!(res1, Err(CaptureError::NoBrowserAvailable)),
            "expected NoBrowserAvailable for empty command spec, got {res1:?}"
        );
        let mut acts1 = Vec::new();
        while let Ok(ev) = rx1.try_recv() {
            if let CaptureEvent::Activity(act) = ev {
                acts1.push(act);
            }
        }
        assert!(
            acts1.iter().any(|a| a.active && a.state == "probing"),
            "expected initial active probing activity before pre-spawn error: {acts1:?}"
        );
        let last1 = acts1.last().expect("must emit trailing idle activity");
        assert!(!last1.active && last1.state == "idle" && !last1.browser_visible);
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "idle");
        }

        // 2. Pre-spawn resolve_proxy_endpoint fail-closed error on invalid non-direct proxy route
        // during headless promotion leaves last_activity idle and emits idle activity.
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let mut bad_proxy_req = CaptureSessionRequest::new("https://example.com/file.bin");
        bad_proxy_req.route = RouteSpec {
            route_id: "broken-proxy".into(),
            label: "broken".into(),
            proxy_url: None,
            redacted_url: String::new(),
            is_direct: false,
            scheme: "http".into(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            local_address: None,
        };
        let res2 = mgr
            .open_url_with_spec(
                bad_proxy_req.clone(),
                tx2.clone(),
                OpenUrlLaunchSpec {
                    my_cancel_gen: 0,
                    expected_session_seq: None,
                    initial_state: "probing",
                    browser_spec: empty_cmd_spec,
                    capture_root_override: Some(dir.path().to_path_buf()),
                    navigate_url_override: None,
                },
            )
            .await;
        assert!(
            matches!(res2, Err(CaptureError::Other(ref msg)) if msg.contains("refusing direct fallback")),
            "expected fail-closed proxy error, got {res2:?}"
        );
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = None;
            inner.event_tx = Some(tx2);
            inner.session_seq = 10;
            inner.cancel_gen = 2;
            inner.promoting_headless_seq = None;
            inner.headless_mode = true;
            inner.window_hidden = true;
            inner.current_url = "https://example.com/file.bin".into();
            inner.context.orig_url = "https://example.com/file.bin".into();
            inner.active_request = Some(bad_proxy_req);
        }
        mgr.emit_activity(true, "probing", "https://example.com/file.bin", 0, 0, Some(false));
        while rx2.try_recv().is_ok() {}
        assert!(!mgr.promote_headless_to_visible("human_gate").await);
        let mut saw_idle2 = false;
        while let Ok(ev) = rx2.try_recv() {
            if let CaptureEvent::Activity(act) = ev && !act.active && act.state == "idle" {
                saw_idle2 = true;
            }
        }
        assert!(saw_idle2, "failed proxy pre-spawn promotion must emit idle");
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "idle");
        }

        // 3. emit_idle_if_still_active_session only emits when !shut_down && session_seq & cancel_gen match.
        let (tx3, mut rx3) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx3);
            inner.session_seq = 20;
            inner.cancel_gen = 5;
            inner.shut_down = false;
        }
        mgr.emit_activity(true, "probing", "https://active.example/file", 0, 0, Some(true));
        while rx3.try_recv().is_ok() {}

        // Stale session_seq or cancel_gen must NOT clobber active session
        mgr.emit_idle_if_still_active_session(19, 5);
        mgr.emit_idle_if_still_active_session(20, 4);
        assert!(rx3.try_recv().is_err());
        assert!(mgr.shared.inner.lock().last_activity.active);

        // Shut-down manager must NOT emit idle
        mgr.shared.inner.lock().shut_down = true;
        mgr.emit_idle_if_still_active_session(20, 5);
        assert!(rx3.try_recv().is_err());
        assert!(mgr.shared.inner.lock().last_activity.active);

        // Exact matching active session emits idle and clears last_activity
        mgr.shared.inner.lock().shut_down = false;
        mgr.emit_idle_if_still_active_session(20, 5);
        let ev3 = rx3.try_recv().expect("matching session must emit idle");
        assert!(matches!(ev3, CaptureEvent::Activity(ref a) if !a.active && a.state == "idle"));
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "idle");
        }
    }

    #[test]
    fn resolve_headless_resume_url_falls_back_on_error_non_http_and_ssrf() {
        let orig = "https://filehost.example/dl/12345";

        // Valid intermediate challenge URL is preserved
        assert_eq!(
            resolve_headless_resume_url(orig, "https://challenges.cloudflare.com/turnstile/step"),
            "https://challenges.cloudflare.com/turnstile/step"
        );
        // Same-origin/redirect HTTPS URL is preserved
        assert_eq!(
            resolve_headless_resume_url(orig, "https://cdn.filehost.example/step2"),
            "https://cdn.filehost.example/step2"
        );

        // Non-HTTP error pages, special schemes, empty URLs, and internal SSRF targets fall back to orig_url
        for bad_cur in [
            "chrome-error://chromewebdata/",
            "about:blank",
            "data:text/html,<h1>err</h1>",
            "blob:https://filehost.example/uuid",
            "http://127.0.0.1:9222/json",
            "http://[::1]:8080/admin",
            "file:///etc/passwd",
            "",
            "   ",
        ] {
            assert_eq!(
                resolve_headless_resume_url(orig, bad_cur),
                orig,
                "expected fallback to orig_url for current_url={bad_cur}"
            );
        }

        // Explicitly internal orig_url allows internal resume URL
        let local_orig = "http://127.0.0.1:8080/start";
        assert_eq!(
            resolve_headless_resume_url(local_orig, "http://127.0.0.1:8080/step2"),
            "http://127.0.0.1:8080/step2"
        );
    }

    #[tokio::test]
    async fn open_url_with_navigate_override_pins_orig_url_and_navigates_to_resume_url() {
        use futures::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message;

        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let navigated_urls = Arc::new(Mutex::new(Vec::<String>::new()));
        let nav_srv = navigated_urls.clone();

        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                return;
            };
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(v) = serde_json::from_str::<Value>(txt.as_str()) else {
                    continue;
                };
                let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                let method = v.get("method").and_then(|x| x.as_str()).unwrap_or("");
                if method == "Page.navigate"
                    && let Some(u) = v.pointer("/params/url").and_then(|x| x.as_str())
                {
                    nav_srv.lock().push(u.to_string());
                }
                let result = match method {
                    "Page.addScriptToEvaluateOnNewDocument" => json!({ "identifier": "1" }),
                    "Browser.getWindowForTarget" => json!({ "windowId": 1 }),
                    _ => json!({}),
                };
                let resp = json!({ "id": id, "result": result });
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/nav-override");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.pid = Some(999_999);
            inner.cdp = Some(cdp.clone());
            inner.headless_mode = false;
            inner.primary_target_id = "T1".into();
            inner.primary_session_id = "S1".into();
            inner.allowed_page_targets.insert("T1".into());
            inner.visited_primary_targets.insert("T1".into());
        }

        let orig = "https://filehost.example/file/abc";
        let challenge = "https://challenges.cloudflare.com/turnstile/resume";
        let mut req = CaptureSessionRequest::new(orig);
        req.hidden_first = false;
        req.auto_advance = false;

        let dummy_spec = CaptureBrowserSpec {
            id: "test-chrome".into(),
            name: "Test Chrome".into(),
            short_name: "Chrome".into(),
            kind: CaptureBrowserKind::Native,
            available: true,
            path: "/usr/bin/true".into(),
            command: vec!["/usr/bin/true".into()],
            flatpak_id: String::new(),
            recommended: false,
            active: true,
            note: String::new(),
        };

        let (tx, _rx) = mpsc::unbounded_channel();
        mgr.open_url_with_spec(
            req,
            tx,
            OpenUrlLaunchSpec {
                my_cancel_gen: 0,
                expected_session_seq: None,
                initial_state: "human_gate",
                browser_spec: dummy_spec.clone(),
                capture_root_override: Some(dir.path().to_path_buf()),
                navigate_url_override: Some(challenge.into()),
            },
        )
        .await
        .unwrap();

        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(
                inner.context.orig_url, orig,
                "orig_url must remain pinned to user's original URL"
            );
            assert_eq!(
                inner.active_request.as_ref().map(|r| r.url.as_str()),
                Some(orig),
                "active_request.url must remain pinned to user's original URL"
            );
            assert_eq!(
                inner.current_url, challenge,
                "current_url should track intermediate challenge resume URL"
            );
        }
        assert_eq!(
            navigated_urls.lock().as_slice(),
            &[challenge.to_string()],
            "visible tab must navigate to the validated resume URL"
        );

        // Also verify an unsafe chrome-error:// or internal SSRF override falls back to orig_url
        navigated_urls.lock().clear();
        let mut req2 = CaptureSessionRequest::new(orig);
        req2.hidden_first = false;
        req2.auto_advance = false;
        let (tx2, _rx2) = mpsc::unbounded_channel();
        mgr.open_url_with_spec(
            req2,
            tx2,
            OpenUrlLaunchSpec {
                my_cancel_gen: 0,
                expected_session_seq: None,
                initial_state: "human_gate",
                browser_spec: dummy_spec,
                capture_root_override: Some(dir.path().to_path_buf()),
                navigate_url_override: Some("chrome-error://chromewebdata/".into()),
            },
        )
        .await
        .unwrap();
        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(inner.context.orig_url, orig);
            assert_eq!(inner.current_url, orig);
        }
        assert_eq!(navigated_urls.lock().as_slice(), &[orig.to_string()]);

        mgr.shared.inner.lock().pid = None;
        cdp.close().await;
    }

    #[tokio::test]
    async fn configure_target_session_reads_navigator_languages_in_isolated_world() {
        use futures::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_lang_eval_ctx = Arc::new(Mutex::new(Vec::<Option<i64>>::new()));
        let seen_srv = seen_lang_eval_ctx.clone();

        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                return;
            };
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(v) = serde_json::from_str::<Value>(txt.as_str()) else {
                    continue;
                };
                let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                let method = v.get("method").and_then(|x| x.as_str()).unwrap_or("");
                let result = match method {
                    "Page.getFrameTree" => json!({ "frameTree": { "frame": { "id": "F1" } } }),
                    "Page.createIsolatedWorld" => json!({ "executionContextId": 77 }),
                    "Page.addScriptToEvaluateOnNewDocument" => json!({ "identifier": "1" }),
                    "Runtime.evaluate" => {
                        let expr = v
                            .pointer("/params/expression")
                            .and_then(|x| x.as_str())
                            .unwrap_or("");
                        if expr.contains("navigator.languages") {
                            let ctx_id = v.pointer("/params/contextId").and_then(|x| x.as_i64());
                            seen_srv.lock().push(ctx_id);
                            json!({ "result": { "type": "string", "value": "de-DE,en-US" } })
                        } else {
                            json!({ "result": { "type": "undefined" } })
                        }
                    }
                    _ => json!({}),
                };
                let resp = json!({ "id": id, "result": result });
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/lang-iso");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let mgr = CaptureSessionManager::new();
        mgr.configure_target_session(&cdp, "S1").await;

        assert_eq!(
            seen_lang_eval_ctx.lock().as_slice(),
            &[Some(77)],
            "navigator.languages MUST be evaluated in isolated world contextId, NEVER Main World (None)"
        );
        assert_eq!(
            mgr.shared.inner.lock().accept_language,
            "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"
        );
        cdp.close().await;
    }

    #[test]
    fn extract_eval_string_result_rejects_exception_details_and_non_strings() {
        // Uncaught ReferenceError with exceptionDetails MUST be rejected (never treated as eval_ok)
        let exc_res = json!({
            "result": {
                "type": "object",
                "subtype": "error",
                "description": "ReferenceError: tag is not defined"
            },
            "exceptionDetails": {
                "text": "Uncaught ReferenceError: tag is not defined"
            }
        });
        assert_eq!(extract_eval_string_result(&exc_res), None);

        // Even if a result/value string were somehow present alongside exceptionDetails, reject it
        let exc_with_str = json!({
            "result": { "type": "string", "value": "{\"state\":\"idle\"}" },
            "exceptionDetails": { "text": "Uncaught Error" }
        });
        assert_eq!(extract_eval_string_result(&exc_with_str), None);

        // Non-string / undefined result without exceptionDetails MUST return None
        let undef_res = json!({ "result": { "type": "undefined" } });
        assert_eq!(extract_eval_string_result(&undef_res), None);

        let num_res = json!({ "result": { "type": "number", "value": 42 } });
        assert_eq!(extract_eval_string_result(&num_res), None);

        // Clean string result without exceptionDetails MUST succeed
        let ok_res = json!({ "result": { "type": "string", "value": "{\"state\":\"already_clicked\"}" } });
        assert_eq!(
            extract_eval_string_result(&ok_res),
            Some("{\"state\":\"already_clicked\"}")
        );
    }

    #[tokio::test]
    async fn on_fetch_request_paused_guards_ping_ssrf_and_ads_without_mutating_state() {
        use futures::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let failed_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let continued_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let fr_srv = failed_reqs.clone();
        let cr_srv = continued_reqs.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                match method {
                    "Fetch.failRequest" => {
                        if let Some(rid) = req["params"]["requestId"].as_str() {
                            fr_srv.lock().push(rid.to_string());
                        }
                    }
                    "Fetch.continueRequest" => {
                        if let Some(rid) = req["params"]["requestId"].as_str() {
                            cr_srv.lock().push(rid.to_string());
                        }
                    }
                    _ => {}
                }
                let resp = json!({ "id": id, "result": {} });
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/ping-ssrf");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 11;
            inner.unwrap_mode = true;
            inner.context.orig_url = "https://host.example/file/123".into();
        }

        // Internal SSRF targets, non-http(s) magnet/file pings, and ad trackers MUST be aborted
        for (rid, url) in [
            ("PING-LOOPBACK", "http://127.0.0.1:8080/internal"),
            ("PING-IMDS", "http://169.254.169.254/latest/meta-data/"),
            ("PING-AD", "https://popads.net/track"),
            ("PING-MAGNET", "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"),
            ("PING-BLANK", "about:blank"),
        ] {
            mgr.on_fetch_request_paused(
                &json!({
                    "requestId": rid,
                    "resourceType": "Ping",
                    "request": {
                        "url": url,
                        "method": "POST",
                        "headers": { "Content-Type": "text/ping" }
                    }
                }),
                None,
            )
            .await;
        }

        // Benign same-origin Ping POST MUST continue WITHOUT mutating POST/navigation/download state
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "PING-SAFE",
                "resourceType": "Ping",
                "request": {
                    "url": "https://host.example/telemetry",
                    "method": "POST",
                    "headers": { "Content-Type": "text/ping", "Accept-Language": "fr-FR" }
                }
            }),
            None,
        )
        .await;

        tokio::time::sleep(Duration::from_millis(80)).await;

        let failed = failed_reqs.lock().clone();
        let continued = continued_reqs.lock().clone();
        for bad in ["PING-LOOPBACK", "PING-IMDS", "PING-AD", "PING-MAGNET", "PING-BLANK"] {
            assert!(
                failed.contains(&bad.to_string()),
                "Ping target {bad} must be aborted via Fetch.failRequest; failed={failed:?}"
            );
            assert!(
                !continued.contains(&bad.to_string()),
                "Ping target {bad} must NOT be continued"
            );
        }
        assert!(continued.contains(&"PING-SAFE".to_string()));
        assert!(!failed.contains(&"PING-SAFE".to_string()));

        // Verify Ping did NOT mutate last_post_at, recent_requests, recent_req_headers, or claim download,
        // and magnet: Ping did NOT trigger UnwrappedUrl.
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.last_post_at.is_none(), "Ping POST must not poison last_post_at");
            assert!(inner.recent_requests.is_empty(), "Ping must not mutate recent_requests");
            assert!(inner.recent_req_headers.is_empty(), "Ping must not mutate recent_req_headers");
            assert!(!inner.preintercept_claimed, "Ping must not trigger download pre-intercept");
        }
        assert!(
            rx.try_recv().is_err(),
            "Ping requests (including magnet: ping) must not emit capture/unwrap events"
        );

        cdp.close().await;
    }

    #[test]
    fn should_treat_preintercept_as_slot_busy_requires_confirmed_response_stage() {
        let slot_verdict = PreInterceptVerdict::SlotContention {
            reason: "HTTP 503 Parallel downloads are not allowed".into(),
        };
        assert!(!should_treat_preintercept_as_slot_busy(
            &slot_verdict,
            false,
            false
        ));
        assert!(!should_treat_preintercept_as_slot_busy(
            &slot_verdict,
            false,
            true
        ));
        assert!(!should_treat_preintercept_as_slot_busy(
            &slot_verdict,
            true,
            false
        ));
        assert!(should_treat_preintercept_as_slot_busy(
            &slot_verdict,
            true,
            true
        ));

        let rejected_slot = PreInterceptVerdict::Rejected {
            reason: "HTTP 503 Parallel downloads are not allowed".into(),
        };
        assert!(!should_treat_preintercept_as_slot_busy(
            &rejected_slot,
            false,
            false
        ));
        assert!(!should_treat_preintercept_as_slot_busy(
            &rejected_slot,
            false,
            true
        ));
        assert!(!should_treat_preintercept_as_slot_busy(
            &rejected_slot,
            true,
            false
        ));
        assert!(should_treat_preintercept_as_slot_busy(
            &rejected_slot,
            true,
            true
        ));

        let rejected_non_slot = PreInterceptVerdict::Rejected {
            reason: "received text/html instead of binary".into(),
        };
        assert!(!should_treat_preintercept_as_slot_busy(
            &rejected_non_slot,
            true,
            true
        ));

        for is_resp in [false, true] {
            for confirmed in [false, true] {
                assert!(!should_treat_preintercept_as_slot_busy(
                    &PreInterceptVerdict::Claimed,
                    is_resp,
                    confirmed
                ));
            }
        }
    }

    #[tokio::test]
    async fn request_stage_slot_contention_bypasses_and_resumes_chrome_instead_of_aborting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let methods_srv = methods_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                methods_srv.lock().push(method.clone());
                let resp = match method.as_str() {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into())).await.unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/req-slot-bypass");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 3;
            inner.preintercept_claimed = true;
            inner.context.orig_url = "https://cf-host.example/file/99".into();
            inner.context.auto_advance = false;
        }

        let ctx = mgr.shared.inner.lock().context.clone();
        let challenge_url = "https://dl1.cf-host.example/download/cf-503-challenge.zip".to_string();
        let mgr_task = mgr.clone();
        let url_clone = challenge_url.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .handle_preintercept_download(
                    url_clone,
                    HashMap::new(),
                    ctx,
                    "https://cf-host.example/file/99".into(),
                    DEFAULT_CAPTURE_USER_AGENT.into(),
                    3,
                    0,
                    "REQ-SLOT-3".into(),
                    false,
                    None,
                    None,
                )
                .await;
        });

        let mut saw_retry = false;
        let mut saw_completed = false;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .ok()
            .flatten()
        {
            match ev {
                CaptureEvent::PreInterceptDownload { verdict_tx, .. } => {
                    let _ = verdict_tx.send(PreInterceptVerdict::SlotContention {
                        reason: "HTTP 503 Service Unavailable (Cloudflare challenge)".into(),
                    });
                }
                CaptureEvent::PreInterceptRetry { .. } => saw_retry = true,
                CaptureEvent::Completed(_) => saw_completed = true,
                CaptureEvent::Activity(a) if a.state == "probing" => break,
                _ => {}
            }
        }
        handle.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(
            !saw_retry,
            "Request-stage SlotContention must NOT emit PreInterceptRetry"
        );
        assert!(
            !saw_completed,
            "Request-stage SlotContention must NOT emit Completed"
        );
        assert!(
            is_preintercept_bypassed(&challenge_url),
            "Request-stage SlotContention must mark exact-URL bypass"
        );
        assert!(
            !mgr.shared.inner.lock().preintercept_claimed,
            "Request-stage SlotContention must release preintercept_claimed"
        );
        let methods = methods_seen.lock().clone();
        assert!(
            methods.iter().any(|m| m == "Fetch.continueRequest"),
            "Request-stage SlotContention must resume Chromium via Fetch.continueRequest; saw {methods:?}"
        );
        assert!(
            !methods.iter().any(|m| m == "Fetch.failRequest"),
            "Request-stage SlotContention must NOT abort Chromium via Fetch.failRequest; saw {methods:?}"
        );
        cdp.close().await;
    }
}
