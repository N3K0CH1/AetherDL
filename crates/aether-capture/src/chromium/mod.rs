// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Persistent Chromium/Edge capture session manager over CDP with hidden-first automation,
//! isolated-world Flow Assistant, strict 0-click CAPTCHA reveal/promotion, Fetch Request/Response
//! pre-intercept with Fileq single-slot contention recovery, and safe browser-stream fallback.

mod fetch;
mod flow;
mod launcher;
mod targets;

#[cfg(test)]
mod tests;

use targets::TargetRegistry;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};

use aether_core::fs_io::{enforce_private_permissions, safe_rmtree};
use aether_core::models::{CaptureActivity, RouteSpec};
use aether_core::platform::{default_download_dir, kill_process_tree, ChildProcessTreeGuard};
use aether_core::proxy::LocalSocksHttpRelay;

use crate::cdp::CdpClient;
use crate::cookies::save_capture_cookies;
use crate::policy::{
    collect_chromium_capture_roots, default_chromium_capture_root, CaptureBrowserSpec,
    DEFAULT_CAPTURE_USER_AGENT, HUMAN_GATE_BANNER_TEXT,
};
use crate::{
    redact_headers_for_debug, redact_proxy_url_for_debug, CaptureError, CaptureEvent,
    DownloadHandoffCallback,
};

pub use crate::PreInterceptInfo;
#[cfg(test)]
pub(crate) use launcher::split_proxy_url_credentials;
pub use launcher::{
    is_chromium_profile_live, normalize_profile_exit_state, prune_stale_staging_dir,
    resolve_safe_staging_path, unlink_safe_staging_file,
};

const MAX_FLOW_CLICK_STEPS: u32 = 12;
const MAX_POPUP_RETRY_CLICKS: u32 = 3;
const STALL_IDENTICAL_COUNTDOWN_TICKS: u32 = 3;
const STUCK_REVEAL_TICKS: u32 = 7;
const SLOT_RELEASE_WAIT_MS: u64 = 450;
const RECENT_REQUEST_CACHE_CAP: usize = 256;

/// Create a directory tree with atomic `0o700` permissions on Unix and private ACLs everywhere.
pub(super) fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    enforce_private_permissions(dir, true);
    Ok(())
}

/// Bounded insertion-order (LRU-refreshed) map that evicts only the oldest entry at capacity
/// instead of blanket-clearing recent download headers or redirect history.
pub(super) struct BoundedFifoMap<V> {
    cap: usize,
    map: HashMap<String, V>,
    order: VecDeque<String>,
}

impl<V> BoundedFifoMap<V> {
    pub(super) fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub(super) fn insert(&mut self, key: String, value: V) {
        if self.map.contains_key(&key) {
            self.order.retain(|k| k != &key);
        } else {
            while self.map.len() >= self.cap {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, value);
    }

    pub(super) fn get(&self, key: &str) -> Option<&V> {
        self.map.get(key)
    }

    pub(super) fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.map.len()
    }
}

/// Bounded FIFO set that evicts only the oldest entry at capacity.
pub(super) struct BoundedFifoSet {
    cap: usize,
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl BoundedFifoSet {
    pub(super) fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    pub(super) fn contains(&self, key: &str) -> bool {
        self.set.contains(key)
    }

    pub(super) fn insert(&mut self, key: String) -> bool {
        if self.set.contains(&key) {
            return false;
        }
        while self.set.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.set.insert(key)
    }

    pub(super) fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }
}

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

/// Configuration for starting a browser capture session.
#[derive(Clone)]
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

impl fmt::Debug for CaptureSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_endpoint = self
            .chromium_proxy_endpoint
            .as_ref()
            .map(|(srv, u, p)| {
                (
                    redact_proxy_url_for_debug(srv),
                    if u.is_empty() { "" } else { "<redacted>" },
                    if p.is_empty() { "" } else { "<redacted>" },
                )
            });
        f.debug_struct("CaptureSessionRequest")
            .field("url", &self.url)
            .field("preferred_browser", &self.preferred_browser)
            .field("save_dir", &self.save_dir)
            .field("hidden_first", &self.hidden_first)
            .field("auto_advance", &self.auto_advance)
            .field("unwrap_mode", &self.unwrap_mode)
            .field("skip_preintercept", &self.skip_preintercept)
            .field("premium_multi_chunk", &self.premium_multi_chunk)
            .field("route_id", &self.route.route_id)
            .field(
                "route_proxy_url",
                &self
                    .route
                    .proxy_url
                    .as_deref()
                    .map(redact_proxy_url_for_debug),
            )
            .field("chromium_proxy_endpoint", &redacted_endpoint)
            .field("extra_args_len", &self.extra_args.len())
            .finish()
    }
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
// Internal Session State
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub(super) struct LiveBrowserDownload {
    pub(super) guid: String,
    pub(super) orig_url: String,
    pub(super) url: String,
    pub(super) filename: String,
    pub(super) headers: HashMap<String, String>,
    pub(super) host_key: String,
    pub(super) route_id: String,
    pub(super) part_path: PathBuf,
    pub(super) total_bytes: u64,
    pub(super) received_bytes: u64,
    pub(super) last_bytes: u64,
    pub(super) last_tick: Instant,
    pub(super) ewma_bps: f64,
    pub(super) session_seq: u64,
    pub(super) cancelled: bool,
    pub(super) completed: bool,
}

impl fmt::Debug for LiveBrowserDownload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveBrowserDownload")
            .field("guid", &self.guid)
            .field("orig_url", &self.orig_url)
            .field("url", &self.url)
            .field("filename", &self.filename)
            .field("headers", &redact_headers_for_debug(&self.headers))
            .field("host_key", &self.host_key)
            .field("route_id", &self.route_id)
            .field("part_path", &self.part_path)
            .field("total_bytes", &self.total_bytes)
            .field("received_bytes", &self.received_bytes)
            .field("session_seq", &self.session_seq)
            .field("cancelled", &self.cancelled)
            .field("completed", &self.completed)
            .finish()
    }
}

#[derive(Clone)]
pub(super) struct SessionContext {
    pub(super) orig_url: String,
    pub(super) save_dir: PathBuf,
    pub(super) route_id: String,
    pub(super) proxy_url: String,
    pub(super) auto_advance: bool,
    pub(super) premium_multi_chunk: bool,
}

impl fmt::Debug for SessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionContext")
            .field("orig_url", &self.orig_url)
            .field("save_dir", &self.save_dir)
            .field("route_id", &self.route_id)
            .field("proxy_url", &redact_proxy_url_for_debug(&self.proxy_url))
            .field("auto_advance", &self.auto_advance)
            .field("premium_multi_chunk", &self.premium_multi_chunk)
            .finish()
    }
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

pub(super) struct OpenUrlLaunchSpec<'a> {
    pub(super) my_cancel_gen: u64,
    pub(super) expected_session_seq: Option<u64>,
    pub(super) initial_state: &'a str,
    pub(super) browser_spec: CaptureBrowserSpec,
    pub(super) capture_root_override: Option<PathBuf>,
    pub(super) navigate_url_override: Option<String>,
    pub(super) seed_cookies: Vec<crate::cookies::StoredCookie>,
}

pub(super) struct SessionInner {
    pub(super) pid: Option<u32>,
    pub(super) child: Option<launcher::SpawnedChild>,
    pub(super) proc_guard: Option<ChildProcessTreeGuard>,
    pub(super) profile_lock: Option<fs::File>,
    pub(super) cdp: Option<CdpClient>,
    pub(super) relay: Option<LocalSocksHttpRelay>,
    pub(super) event_tx: Option<mpsc::UnboundedSender<CaptureEvent>>,
    pub(super) download_handoff_cb: Option<DownloadHandoffCallback>,
    pub(super) user_agent: String,
    pub(super) browser_short_name: String,
    pub(super) active_browser_spec: Option<CaptureBrowserSpec>,
    pub(super) active_request: Option<CaptureSessionRequest>,
    pub(super) active_capture_root: Option<PathBuf>,
    pub(super) ephemeral_profile_dir: Option<PathBuf>,
    pub(super) staging_dir: PathBuf,
    targets: TargetRegistry,
    pub(super) current_url: String,
    pub(super) accept_language: String,
    pub(super) context: SessionContext,
    pub(super) unwrap_mode: bool,
    pub(super) skip_preintercept: bool,
    pub(super) preintercept_claimed: bool,
    pub(super) unwrap_flag_script_ids: HashMap<String, String>,
    pub(super) guard_script_ids: HashMap<String, String>,
    pub(super) configured_sessions: HashMap<String, Option<Arc<tokio::sync::watch::Sender<bool>>>>,
    pub(super) recent_requests: BoundedFifoMap<(String, String)>,
    pub(super) recent_req_headers: BoundedFifoMap<HashMap<String, String>>,
    pub(super) proxy_auth: (String, String),
    pub(super) active_proxy_sig: (String, String, String, bool),
    pub(super) active_upstream_proxy_sig: Option<String>,
    pub(super) proxy_auth_attempted: BoundedFifoSet,
    pub(super) browser_fetch_enabled: bool,
    pub(super) window_minimized: bool,
    pub(super) window_hidden: bool,
    pub(super) headless_mode: bool,
    pub(super) promoting_headless_seq: Option<u64>,
    pub(super) suppress_human_gate_toast_url: Option<String>,
    pub(super) in_human_gate: bool,
    pub(super) non_human_gate_ticks: u32,
    pub(super) human_gate_notified_seq: u64,
    pub(super) cooldown_notified_seq: u64,
    pub(super) countdown_stall_revealed_seq: u64,
    pub(super) stuck_revealed_seq: u64,
    pub(super) countdown_last_val: Option<u32>,
    pub(super) countdown_initial_secs: u32,
    pub(super) countdown_same_ticks: u32,
    pub(super) flow_step_count: u32,
    pub(super) popup_retry_count: u32,
    pub(super) next_poll_interval: Duration,
    pub(super) in_progress_ticks: u32,
    pub(super) stuck_ticks: u32,
    pub(super) blank_ticks: u32,
    pub(super) last_observed_url: String,
    pub(super) last_click_at: Option<Instant>,
    pub(super) last_post_at: Option<Instant>,
    pub(super) last_popup_blocked_at: Option<Instant>,
    pub(super) session_seq: u64,
    pub(super) cancel_gen: u64,
    pub(super) shut_down: bool,
    pub(super) live_downloads: HashMap<String, LiveBrowserDownload>,
    pub(super) in_flight_download_begins: HashSet<String>,
    pub(super) pending_download_progress: HashMap<String, Vec<Value>>,
    pub(super) cancelled_download_guids: HashSet<String>,
    pub(super) handoff_cancelled_guids: HashSet<String>,
    pub(super) last_activity: CaptureActivity,
    pub(super) flow_stop: Arc<Notify>,
}

impl SessionInner {
    fn new() -> Self {
        Self {
            pid: None,
            child: None,
            proc_guard: None,
            profile_lock: None,
            cdp: None,
            relay: None,
            event_tx: None,
            download_handoff_cb: None,
            user_agent: DEFAULT_CAPTURE_USER_AGENT.into(),
            browser_short_name: "Chrome".into(),
            active_browser_spec: None,
            active_request: None,
            active_capture_root: None,
            ephemeral_profile_dir: None,
            staging_dir: default_chromium_capture_root().join("staging"),
            targets: TargetRegistry::new(),
            current_url: String::new(),
            accept_language: String::new(),
            context: SessionContext::default(),
            unwrap_mode: false,
            skip_preintercept: false,
            preintercept_claimed: false,
            unwrap_flag_script_ids: HashMap::new(),
            guard_script_ids: HashMap::new(),
            configured_sessions: HashMap::new(),
            recent_requests: BoundedFifoMap::new(RECENT_REQUEST_CACHE_CAP),
            recent_req_headers: BoundedFifoMap::new(RECENT_REQUEST_CACHE_CAP),
            proxy_auth: (String::new(), String::new()),
            active_proxy_sig: (String::new(), String::new(), String::new(), false),
            active_upstream_proxy_sig: None,
            proxy_auth_attempted: BoundedFifoSet::new(RECENT_REQUEST_CACHE_CAP),
            browser_fetch_enabled: true,
            window_minimized: false,
            window_hidden: false,
            headless_mode: false,
            promoting_headless_seq: None,
            suppress_human_gate_toast_url: None,
            in_human_gate: false,
            non_human_gate_ticks: 0,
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
            in_flight_download_begins: HashSet::new(),
            pending_download_progress: HashMap::new(),
            cancelled_download_guids: HashSet::new(),
            handoff_cancelled_guids: HashSet::new(),
            last_activity: CaptureActivity::default(),
            flow_stop: Arc::new(Notify::new()),
        }
    }

    pub(super) fn is_running(&self) -> bool {
        self.pid.is_some()
            && self
                .cdp
                .as_ref()
                .map(|c| !c.is_closed())
                .unwrap_or(false)
    }

    pub(super) fn has_active_stream(&self) -> bool {
        !self.in_flight_download_begins.is_empty()
            || self.live_downloads.values().any(|d| !d.cancelled)
    }

    pub(super) fn is_subframe(&self, frame_id: &str) -> bool {
        self.targets.is_subframe(frame_id)
    }

    pub(super) fn evict_session_id(&mut self, sid: &str) {
        if !sid.is_empty() {
            self.unwrap_flag_script_ids.remove(sid);
            self.guard_script_ids.remove(sid);
            if let Some(Some(tx)) = self.configured_sessions.remove(sid) {
                let _ = tx.send(true);
            }
        }
    }

    pub(super) fn evict_session_ids(&mut self, sids: &[String]) {
        for sid in sids {
            self.evict_session_id(sid);
        }
    }

    pub(super) fn emit(&self, ev: CaptureEvent) {
        if let Some(ref tx) = self.event_tx {
            let _ = tx.send(ev);
        }
    }
}

pub(super) struct ManagerShared {
    pub(super) inner: Mutex<SessionInner>,
    pub(super) launch_lock: AsyncMutex<()>,
}

impl Drop for ManagerShared {
    fn drop(&mut self) {
        let (pid, child, proc_guard, ephemeral, profile_lock) = {
            let mut inner = self.inner.lock();
            inner.shut_down = true;
            inner.flow_stop.notify_waiters();
            (
                inner.pid.take(),
                inner.child.take(),
                inner.proc_guard.take(),
                inner.ephemeral_profile_dir.take(),
                inner.profile_lock.take(),
            )
        };
        if let Some(mut guard) = proc_guard {
            guard.terminate();
        } else if let Some(p) = pid {
            kill_process_tree(p);
        }
        if let Some(mut ch) = child {
            ch.wait();
        }
        drop(profile_lock);
        if let Some(ep) = ephemeral {
            let _ = safe_rmtree(&ep);
        }
    }
}

/// Manages an active Chromium/Edge CDP capture browser lifecycle with thread-safe controls,
/// isolated-world Flow Assistant automation, and full process-tree teardown on drop.
#[derive(Clone)]
pub struct CaptureSessionManager {
    pub(super) shared: Arc<ManagerShared>,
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

    /// Install or clear an optional `Browser.downloadWillBegin` HTTP probe-and-handoff callback.
    /// When the callback returns `true`, Chromium's single-stream download is cancelled via
    /// `Browser.cancelDownload` and handed off cleanly to the caller's native HTTP engine.
    pub fn set_download_handoff_callback(&self, cb: Option<DownloadHandoffCallback>) {
        self.shared.inner.lock().download_handoff_cb = cb;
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
        self.open_url_internal(req, event_tx, None, None, "probing", None, Vec::new())
            .await
    }

    /// Cancel any in-flight capture launch/session, abort live downloads, and bump generation counters.
    pub async fn cancel(&self) -> u64 {
        let (seq, cdp, drained, stage_root) = {
            let mut inner = self.shared.inner.lock();
            inner.cancel_gen += 1;
            inner.session_seq += 1;
            inner.promoting_headless_seq = None;
            inner.suppress_human_gate_toast_url = None;
            inner.in_flight_download_begins.clear();
            inner.pending_download_progress.clear();
            inner.cancelled_download_guids.clear();
            inner.handoff_cancelled_guids.clear();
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

    /// Cancel a single active browser-managed download stream by `guid` via `Browser.cancelDownload`,
    /// removing only that entry from `live_downloads` and leaving sibling browser streams running.
    pub async fn cancel_download(&self, guid: &str) -> bool {
        let target = guid.trim();
        if target.is_empty() {
            return false;
        }
        let (removed_dl, buffered_progress, cdp, stage_root, had_in_flight, should_idle_close) = {
            let mut inner = self.shared.inner.lock();
            let removed = inner.live_downloads.remove(target);
            let in_flight = inner.in_flight_download_begins.remove(target);
            let buffered = inner
                .pending_download_progress
                .remove(target)
                .unwrap_or_default();
            if in_flight {
                if inner.cancelled_download_guids.len() >= 256 {
                    inner.cancelled_download_guids.clear();
                }
                inner.cancelled_download_guids.insert(target.to_string());
            }
            let mut close_seq = None;
            if (removed.is_some() || in_flight)
                && !inner.has_active_stream()
                && inner.last_activity.state == "streaming"
            {
                let idle = CaptureActivity::default();
                inner.last_activity = idle.clone();
                inner.emit(CaptureEvent::Activity(idle));
                if !inner.in_human_gate && !inner.shut_down {
                    close_seq = Some(inner.session_seq);
                }
            }
            (
                removed,
                buffered,
                inner.cdp.clone(),
                inner.staging_dir.clone(),
                in_flight,
                close_seq,
            )
        };
        if removed_dl.is_none() && !had_in_flight {
            return false;
        }
        if let Some(ref client) = cdp {
            let _ = client.browser_cancel_download(target).await;
        }
        if let Some(dl) = removed_dl {
            unlink_safe_staging_file(&dl.part_path, &[stage_root.as_path()]);
        }
        for ev_params in buffered_progress {
            if let Some(fp) = ev_params
                .get("filePath")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                && let Some(safe_fp) = resolve_safe_staging_path(fp, &[stage_root.as_path()])
            {
                unlink_safe_staging_file(&safe_fp, &[stage_root.as_path()]);
            }
        }
        if let Some(seq) = should_idle_close {
            let mgr = self.clone();
            tokio::spawn(async move {
                mgr.close_internal(false, false, Some(seq)).await;
            });
        }
        true
    }

    /// Send `Browser.cancelDownload` to Chromium for a `guid` that is being handed off to the
    /// native HTTP engine BEFORE starting native workers (so single-slot hosters do not collide),
    /// without marking the download as user-cancelled.
    pub async fn cancel_browser_download_for_handoff(
        &self,
        guid: &str,
        expected_session_seq: u64,
    ) -> bool {
        let target = guid.trim();
        if target.is_empty() {
            return false;
        }
        let cdp = {
            let mut inner = self.shared.inner.lock();
            if inner.shut_down
                || inner.session_seq != expected_session_seq
                || inner.cancelled_download_guids.contains(target)
            {
                return false;
            }
            if inner.cdp.is_some() {
                if inner.handoff_cancelled_guids.len() >= 256 {
                    inner.handoff_cancelled_guids.clear();
                }
                inner.handoff_cancelled_guids.insert(target.to_string());
            }
            inner.cdp.clone()
        };
        if let Some(client) = cdp {
            let _ = client.browser_cancel_download(target).await;
        }
        true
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
                inner.targets.primary_id().to_string(),
                inner.targets.primary_session().to_string(),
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
            inner.suppress_human_gate_toast_url = None;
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
                create_private_dir_all(&target)?;
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Cookie Export & Activity Emission
    // -----------------------------------------------------------------------

    pub(super) async fn export_cookies_persist(&self) -> Vec<crate::cookies::StoredCookie> {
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

    pub(super) fn emit_idle_if_still_active_session(&self, cur_seq: u64, my_cancel_gen: u64) {
        let mut inner = self.shared.inner.lock();
        if !inner.shut_down && inner.cancel_gen == my_cancel_gen && inner.session_seq == cur_seq {
            let idle = CaptureActivity::default();
            inner.last_activity = idle.clone();
            inner.emit(CaptureEvent::Activity(idle));
        }
    }

    pub(super) fn emit_activity(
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
            flow::status_host_from_url(&eff_url)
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
}
