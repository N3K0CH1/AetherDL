// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Central [`AetherEngine`] orchestrator managing downloads, LinkGrabber staging,
//! proxy pool, quotas, BitTorrent sessions, browser capture, settings, and shutdown.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use aether_capture::{
    CaptureBrowserDetection, CaptureSessionManager, CookieBrowserInfo,
    PreInterceptVerdict as CapturePreInterceptVerdict, clear_browser_cookie_cache,
    detect_capture_browsers as capture_detect_browsers,
    detect_cookie_browsers as capture_detect_cookie_browsers, load_browser_cookies,
};
use aether_core::database::Database;
use aether_core::fs_io::{
    compute_file_sha256, disk_usage, enforce_private_permissions, lexical_normalize_path,
    part_path, safe_rmtree, safe_unlink, strip_win_long_prefix, win_long_fs_path,
};
use aether_core::models::{
    AppSettings, DownloadItem, DownloadStatus, EngineStatusRow, GrabbedItem, ProxyEntry,
    ProxySummary, ProxyUiStatus, new_short_id, sanitize_route_label, unix_now_f64,
};
#[cfg(windows)]
use aether_core::platform::open_path;
use aether_core::platform::{
    SleepInhibitor, app_cache_dir, app_data_dir, send_desktop_notification,
};
#[cfg(not(windows))]
use aether_core::platform::{is_executable_file, spawn_command_retry_busy};
use aether_core::proxy::{
    DUAL_STACK_DIRECT_IDS, ProxyManager, base_proxy_id, build_entry_proxy_url, is_debrid_cdn_url,
};
use aether_core::quotas::{QuotaTracker, host_key_from_url, is_ip_scoped_quota_host};
use aether_core::security::{
    extract_compound_ext, is_allowed_legal_doc, is_loopback_url, is_valid_remote_http_url,
    redact_proxy_secrets, sanitize_filename,
};
use aether_net::CancelToken;
use aether_net::client::{
    HttpClientConfig, RedirectHopGuard, build_http_client, clear_http_client_pool,
    get_or_build_http_client, send_with_redirects, send_with_redirects_guarded,
};
use aether_net::limiter::TokenBucketLimiter;
use aether_net::reconnect::{
    ReconnectCoordinator, ReconnectHooks, ReconnectResult, parse_strict_ip_response,
};
use aether_net::updater::{
    GITHUB_LATEST_RELEASE_API, UpdateCheckReport, UpdateProgressCallback, YTDLP_LATEST_RELEASE_API,
    check_for_updates, detect_local_tools,
    download_and_verify_app_update as net_download_app_update, update_ytdlp as net_update_ytdlp,
};
use aether_resolvers::bencode::{resolve_local_torrent_path, torrents_store_dir};
use aether_resolvers::debrid::{
    DebridAccountStatus, invalidate_domain_cache, test_account as test_debrid_account,
};
use aether_resolvers::{TorrentSession, detect_torrent_engines};
use anyhow::{Result, anyhow};
use futures::future::join_all;
use futures::stream::{self, StreamExt};
use http::Method;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::coordinator::CoordinatorState;
use crate::{
    CaptureActivity, CookieTestResult, EMBEDDED_LICENSE, EMBEDDED_NOTICE, EngineEvent,
    EngineSnapshot, GrabberSnapshot, ProxyTestResult,
};

pub(crate) const SPEED_HISTORY_LEN: usize = 60;
pub(crate) const MAX_GRAB_CONCURRENCY: usize = 8;
const EVENT_CHANNEL_CAPACITY: usize = 512;
const TASK_EXIT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const GRABBER_COALESCE_INTERVAL: Duration = Duration::from_millis(75);
const DISK_USAGE_CACHE_TTL: Duration = Duration::from_secs(5);
const PROXY_TEST_IP_PROBES: &[&str] = &[
    "https://api.ipify.org?format=json",
    "https://icanhazip.com",
    "https://ifconfig.me/ip",
];

/// Broadcastable exit notification for a tracked asynchronous worker or extraction task.
#[derive(Clone)]
pub(crate) struct ExitSignal {
    rx: watch::Receiver<bool>,
}

impl ExitSignal {
    pub(crate) fn pair() -> (ExitGuard, Self) {
        let (tx, rx) = watch::channel(false);
        (ExitGuard { tx: Some(tx) }, Self { rx })
    }

    pub(crate) async fn wait(&self) {
        let mut rx = self.rx.clone();
        if *rx.borrow() {
            return;
        }
        let _ = rx.wait_for(|done| *done).await;
    }

    pub(crate) fn is_done(&self) -> bool {
        *self.rx.borrow()
    }
}

/// RAII sender half of [`ExitSignal`]; automatically wakes all waiters when dropped.
pub(crate) struct ExitGuard {
    tx: Option<watch::Sender<bool>>,
}

impl Drop for ExitGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(true);
        }
    }
}

/// Handle stored for every live worker or extraction task belonging to a download ID.
#[derive(Clone)]
pub(crate) struct ActiveTaskHandle {
    pub run_id: u64,
    pub cancel_token: CancelToken,
    pub pause_token: CancelToken,
    pub pause_notify: Arc<Notify>,
    pub cancel_notify: Arc<Notify>,
    pub exit: ExitSignal,
}

/// Registration bundle handed to a freshly spawned download worker.
pub(crate) struct WorkerRegistration {
    pub run_id: u64,
    pub pause_token: CancelToken,
    pub cancel_token: CancelToken,
    pub pause_notify: Arc<Notify>,
    pub cancel_notify: Arc<Notify>,
    pub exit_guard: ExitGuard,
    pub prior_exits: Vec<ExitSignal>,
}

/// RAII cleanup guard ensuring worker maps and exit barriers always release, even on panic.
pub(crate) struct ActiveTaskGuard {
    engine: Arc<AetherEngine>,
    id: String,
    run_id: u64,
    cleanup_worker_maps: bool,
    completed_normally: bool,
    exit_guard: Option<ExitGuard>,
}

impl ActiveTaskGuard {
    pub(crate) fn worker(
        engine: Arc<AetherEngine>,
        id: String,
        run_id: u64,
        exit_guard: ExitGuard,
    ) -> Self {
        Self {
            engine,
            id,
            run_id,
            cleanup_worker_maps: true,
            completed_normally: false,
            exit_guard: Some(exit_guard),
        }
    }

    pub(crate) fn mark_finished(&mut self) {
        self.completed_normally = true;
    }

    pub(crate) fn auxiliary(
        engine: Arc<AetherEngine>,
        id: String,
        run_id: u64,
        exit_guard: ExitGuard,
    ) -> Self {
        Self {
            engine,
            id,
            run_id,
            cleanup_worker_maps: false,
            completed_normally: true,
            exit_guard: Some(exit_guard),
        }
    }
}

impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        let abnormal_worker_exit = self.cleanup_worker_maps && !self.completed_normally;
        let mut updated_failed = false;
        let mut torrent_gid_to_pause: Option<String> = None;
        let mut deferred_pending_tx: Option<oneshot::Sender<aether_capture::PreInterceptVerdict>> =
            None;

        if abnormal_worker_exit {
            // Acquire `downloads.write()` FIRST and re-verify `is_current_worker` +
            // `shutting_down` INSIDE the lock (preserving global `downloads -> coord` and
            // `downloads -> preintercept_txs` lock order) so a stale/panicked worker can
            // never clobber a newer worker or graceful shutdown state.
            let (pending_tx, updated, tg_pause) = {
                let mut map = self.engine.downloads.write();
                if self.engine.is_current_worker(&self.id, self.run_id) {
                    let tx = self.engine.preintercept_txs.lock().remove(&self.id);
                    if !self.engine.shutting_down.load(Ordering::Acquire)
                        && let Some(it) = map.get_mut(&self.id)
                        && matches!(
                            it.status,
                            DownloadStatus::Downloading
                                | DownloadStatus::Extracting
                                | DownloadStatus::Seeding
                        )
                    {
                        let pause_gid = if it.engine.eq_ignore_ascii_case("torrent")
                            && !it.torrent_gid.is_empty()
                        {
                            Some(it.torrent_gid.clone())
                        } else {
                            None
                        };
                        it.status = DownloadStatus::Failed;
                        it.speed_bps = 0.0;
                        it.upload_bps = 0.0;
                        it.eta_seconds = 0;
                        if it.error.is_empty() {
                            it.error = "Download worker terminated unexpectedly".into();
                        }
                        self.engine.persist_download(it, false);
                        (tx, true, pause_gid)
                    } else {
                        (tx, false, None)
                    }
                } else {
                    (None, false, None)
                }
            };
            deferred_pending_tx = pending_tx;
            updated_failed = updated;
            torrent_gid_to_pause = tg_pause;
        }

        // Release worker maps, active task registration, and `exit_guard` BEFORE signaling
        // Chromium or emitting callbacks so listeners/waiters observe clean teardown state.
        self.engine.release_io_owner(&self.id, self.run_id);
        if self.cleanup_worker_maps {
            self.engine.cleanup_worker_tokens(&self.id, self.run_id);
        }
        self.engine.unregister_active_task(&self.id, self.run_id);
        self.exit_guard.take();
        if let Some(tx) = deferred_pending_tx {
            let _ = tx.send(aether_capture::PreInterceptVerdict::Rejected {
                reason: "Download worker terminated unexpectedly".into(),
            });
        }

        if updated_failed {
            tracing::error!(
                id = %self.id,
                run_id = self.run_id,
                "Download worker exited abnormally (panic/abort); marked item Failed to preserve queue slots"
            );
            self.engine.emit_downloads_updated(true);
        }
        if let Some(gid) = torrent_gid_to_pause
            && let Some(rt) = self.engine.runtime_handle()
        {
            let torrents = Arc::clone(&self.engine.torrents);
            rt.spawn(async move {
                let _ = torrents.pause(&gid).await;
            });
        }

        if abnormal_worker_exit {
            self.engine.refresh_sleep_inhibitor();
            self.engine.scheduler_notify.notify_one();
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CaptureSessionMeta {
    pub orig_url: String,
    pub save_dir: PathBuf,
    pub replace_download_id: Option<String>,
    pub grabbed_id: Option<String>,
    pub route_id: String,
    pub route_label: String,
    pub unwrap_mode: bool,
    pub skip_preintercept: bool,
}

pub(crate) type CaptureRotStateMap = HashMap<String, (HashSet<String>, u32)>;
pub(crate) type GrabTaskEntry = (u64, CancelToken, tokio::task::JoinHandle<()>);
pub(crate) type DiskUsageCacheEntry = (String, u64, u64, Instant);

/// Central thread-safe backend orchestrator for AetherDL 2.0.
pub struct AetherEngine {
    pub db: Arc<Database>,
    pub settings: Arc<RwLock<AppSettings>>,
    pub quotas: Arc<QuotaTracker>,
    pub proxies: Arc<ProxyManager>,
    pub limiter: Arc<TokenBucketLimiter>,
    pub torrents: Arc<TorrentSession>,
    pub capture: Arc<CaptureSessionManager>,
    pub reconnect: Arc<ReconnectCoordinator>,
    pub downloads: Arc<RwLock<HashMap<String, DownloadItem>>>,
    /// Cohesive single-lock runtime coordinator owning worker tokens, task barriers,
    /// browser-stream bijection, ready/stop-seed/password maps, extraction barriers,
    /// and BitTorrent GID/infohash reservations (lock order: `downloads -> coord`).
    pub(crate) coord: Arc<Mutex<CoordinatorState>>,
    pub grabbed: Arc<RwLock<Vec<GrabbedItem>>>,
    pub grab_generation: Arc<AtomicU64>,
    pub analyzing_count: Arc<AtomicUsize>,
    pub speed_history: Arc<Mutex<VecDeque<f64>>>,
    /// Peak observed aggregate download speed in bytes/sec (stored lock-free via `f64::to_bits`).
    pub peak_speed_bps: Arc<AtomicU64>,
    /// Last `peak_speed_bps` value persisted to SQLite (stored as `f64::to_bits`) for 1% throttling.
    pub(crate) persisted_peak_speed_bps: Arc<AtomicU64>,
    /// All-time largest completed transfer in bytes (survives restarts & Clear History).
    pub(crate) lifetime_biggest_bytes: Arc<AtomicU64>,
    /// All-time cumulative completed transfer volume in bytes (survives restarts & Clear History).
    pub(crate) lifetime_total_bytes: Arc<AtomicU64>,
    /// All-time completed download count (survives restarts & Clear History).
    pub(crate) lifetime_completed_count: Arc<AtomicU64>,
    /// Serializes `save_lifetime_stats` SQLite writes so concurrent updates never regress records.
    pub(crate) lifetime_stats_lock: Arc<Mutex<()>>,
    pub event_tx: broadcast::Sender<EngineEvent>,
    pub shutting_down: Arc<AtomicBool>,
    pub(crate) self_weak: OnceLock<Weak<AetherEngine>>,

    // Internal coordination state
    pub(crate) imperative_tx: RwLock<Vec<mpsc::UnboundedSender<EngineEvent>>>,
    pub(crate) next_run_id: Arc<AtomicU64>,
    pub(crate) scheduler_notify: Arc<Notify>,
    pub(crate) bg_started: Arc<AtomicBool>,
    pub(crate) ticker_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    pub(crate) proxy_scan_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    pub(crate) grab_semaphore: Arc<tokio::sync::Semaphore>,
    pub(crate) grab_tasks: Arc<Mutex<Vec<GrabTaskEntry>>>,
    pub(crate) capture_bridge_handles: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    pub(crate) capture_bridge_gen: AtomicU64,
    pub(crate) auto_capture_launching: Arc<AtomicBool>,
    pub(crate) grabber_emit_dirty: Arc<AtomicBool>,
    pub(crate) grabber_emit_scheduled: Arc<AtomicBool>,
    pub(crate) last_grabber_emit_at: Arc<Mutex<Option<Instant>>>,
    pub(crate) had_active_cooldowns: Arc<AtomicBool>,
    pub(crate) preintercept_txs:
        Arc<Mutex<HashMap<String, oneshot::Sender<CapturePreInterceptVerdict>>>>,
    pub(crate) capture_rot_state: Arc<Mutex<CaptureRotStateMap>>,
    pub(crate) capture_cooled_routes: Arc<Mutex<HashMap<String, HashSet<String>>>>,
    pub(crate) capture_meta: Arc<Mutex<Option<CaptureSessionMeta>>>,
    pub(crate) last_emitted_sig: Arc<Mutex<Option<u64>>>,
    pub(crate) settings_persist_lock: Arc<Mutex<()>>,
    /// Serializes live BitTorrent limit & DHT propagation so rapid settings edits always
    /// apply the latest committed snapshot in order.
    pub(crate) torrent_sync_lock: Arc<tokio::sync::Mutex<()>>,
    /// Cached `(download_dir, free_bytes, total_bytes, refreshed_at)` refreshed async on a 5s TTL.
    pub(crate) disk_usage_cache: Arc<Mutex<Option<DiskUsageCacheEntry>>>,
    pub(crate) disk_usage_refreshing: Arc<AtomicBool>,
    /// OS idle-sleep inhibitor held while `active_count > 0`, released at `0` or on `shutdown()`.
    pub(crate) sleep_inhibitor: Arc<Mutex<Option<SleepInhibitor>>>,
    pub(crate) sleep_inhibitor_acquiring: Arc<AtomicBool>,
    pub(crate) rt_handle: RwLock<Option<tokio::runtime::Handle>>,
}

impl AetherEngine {
    /// Open the default AetherDL SQLite database and initialize `AetherEngine`.
    pub fn new_default() -> Result<Arc<Self>> {
        let db = Arc::new(Database::open_default()?);
        Self::with_database(db)
    }

    /// Open a SQLite database at `db_path` and initialize `AetherEngine`.
    pub fn open(db_path: &Path) -> Result<Arc<Self>> {
        let db = Arc::new(Database::open(db_path)?);
        Self::with_database(db)
    }

    /// Initialize `AetherEngine` around an existing [`Database`] handle.
    pub fn with_database(db: Arc<Database>) -> Result<Arc<Self>> {
        let mut settings = db.load_settings().unwrap_or_default();
        settings.sanitize();

        let limiter = Arc::new(TokenBucketLimiter::new(settings.speed_limit_kbps));
        let quotas = Arc::new(QuotaTracker::new(Arc::clone(&db)));
        let proxies = Arc::new(ProxyManager::new(Arc::clone(&db)));
        let torrents = db
            .path()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| Arc::new(TorrentSession::with_persistence_root(p.join("torrents"))))
            .unwrap_or_else(|| Arc::new(TorrentSession::new()));
        let capture = Arc::new(CaptureSessionManager::new());
        let reconnect = Arc::new(ReconnectCoordinator::new());

        let (db_peak_speed, db_biggest, db_total, db_completed) = db.load_lifetime_stats();
        let loaded_downloads = db.load_downloads().unwrap_or_default();
        let mut dl_map = HashMap::with_capacity(loaded_downloads.len());
        let mut ready_ids = HashSet::new();
        let mut existing_biggest: u64 = 0;
        let mut existing_total: u64 = 0;
        let mut existing_completed: u64 = 0;
        for item in loaded_downloads {
            if item.status == DownloadStatus::Completed {
                ready_ids.insert(item.id.clone());
                let sz = item.total_bytes.max(item.downloaded_bytes);
                existing_biggest = existing_biggest.max(sz);
                existing_total = existing_total.saturating_add(sz);
                existing_completed = existing_completed.saturating_add(1);
            }
            dl_map.insert(item.id.clone(), item);
        }
        let init_peak = if db_peak_speed.is_finite() && db_peak_speed > 0.0 {
            db_peak_speed
        } else {
            0.0
        };
        let init_biggest = db_biggest.max(existing_biggest);
        let init_total = db_total.max(existing_total);
        let init_completed = db_completed.max(existing_completed);
        let needs_baseline_persist = db_completed == 0 && existing_completed > 0;

        let mut hist = VecDeque::with_capacity(SPEED_HISTORY_LEN);
        for _ in 0..SPEED_HISTORY_LEN {
            hist.push_back(0.0);
        }

        let (event_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let init_disk_cache = {
            let dl_dir = settings.download_dir.clone();
            disk_usage(Path::new(&dl_dir))
                .ok()
                .map(|(free, total)| (dl_dir, free, total, Instant::now()))
        };

        let engine = Arc::new(Self {
            db,
            settings: Arc::new(RwLock::new(settings)),
            quotas,
            proxies,
            limiter,
            torrents,
            capture,
            reconnect,
            downloads: Arc::new(RwLock::new(dl_map)),
            coord: Arc::new(Mutex::new(CoordinatorState::with_ready_ids(ready_ids))),
            grabbed: Arc::new(RwLock::new(Vec::new())),
            grab_generation: Arc::new(AtomicU64::new(1)),
            analyzing_count: Arc::new(AtomicUsize::new(0)),
            speed_history: Arc::new(Mutex::new(hist)),
            peak_speed_bps: Arc::new(AtomicU64::new(init_peak.to_bits())),
            persisted_peak_speed_bps: Arc::new(AtomicU64::new(init_peak.to_bits())),
            lifetime_biggest_bytes: Arc::new(AtomicU64::new(init_biggest)),
            lifetime_total_bytes: Arc::new(AtomicU64::new(init_total)),
            lifetime_completed_count: Arc::new(AtomicU64::new(init_completed)),
            lifetime_stats_lock: Arc::new(Mutex::new(())),
            event_tx,
            shutting_down: Arc::new(AtomicBool::new(false)),
            self_weak: OnceLock::new(),
            imperative_tx: RwLock::new(Vec::new()),
            next_run_id: Arc::new(AtomicU64::new(1)),
            scheduler_notify: Arc::new(Notify::new()),
            bg_started: Arc::new(AtomicBool::new(false)),
            ticker_handle: Arc::new(Mutex::new(None)),
            proxy_scan_handle: Arc::new(Mutex::new(None)),
            grab_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_GRAB_CONCURRENCY)),
            grab_tasks: Arc::new(Mutex::new(Vec::new())),
            capture_bridge_handles: Arc::new(Mutex::new(Vec::new())),
            capture_bridge_gen: AtomicU64::new(0),
            auto_capture_launching: Arc::new(AtomicBool::new(false)),
            grabber_emit_dirty: Arc::new(AtomicBool::new(false)),
            grabber_emit_scheduled: Arc::new(AtomicBool::new(false)),
            last_grabber_emit_at: Arc::new(Mutex::new(None)),
            had_active_cooldowns: Arc::new(AtomicBool::new(false)),
            preintercept_txs: Arc::new(Mutex::new(HashMap::new())),
            capture_rot_state: Arc::new(Mutex::new(HashMap::new())),
            capture_cooled_routes: Arc::new(Mutex::new(HashMap::new())),
            capture_meta: Arc::new(Mutex::new(None)),
            last_emitted_sig: Arc::new(Mutex::new(None)),
            settings_persist_lock: Arc::new(Mutex::new(())),
            torrent_sync_lock: Arc::new(tokio::sync::Mutex::new(())),
            disk_usage_cache: Arc::new(Mutex::new(init_disk_cache)),
            disk_usage_refreshing: Arc::new(AtomicBool::new(false)),
            sleep_inhibitor: Arc::new(Mutex::new(None)),
            sleep_inhibitor_acquiring: Arc::new(AtomicBool::new(false)),
            rt_handle: RwLock::new(tokio::runtime::Handle::try_current().ok()),
        });
        let _ = engine.self_weak.set(Arc::downgrade(&engine));
        if needs_baseline_persist {
            engine.persist_lifetime_stats();
        }
        engine.install_capture_download_handoff_callback();
        Ok(engine)
    }

    /// Return the peak observed aggregate download speed in bytes/sec (lock-free).
    pub fn peak_speed_bps(&self) -> f64 {
        f64::from_bits(self.peak_speed_bps.load(Ordering::Relaxed))
    }

    /// Return the all-time largest completed transfer size in bytes (lock-free).
    pub fn lifetime_biggest_bytes(&self) -> u64 {
        self.lifetime_biggest_bytes.load(Ordering::Relaxed)
    }

    /// Return the all-time cumulative completed transfer volume in bytes (lock-free).
    pub fn lifetime_total_bytes(&self) -> u64 {
        self.lifetime_total_bytes.load(Ordering::Relaxed)
    }

    /// Return the all-time completed download count (lock-free).
    pub fn lifetime_completed_count(&self) -> u64 {
        self.lifetime_completed_count.load(Ordering::Relaxed)
    }

    pub(crate) fn persist_lifetime_stats(&self) {
        let _guard = self.lifetime_stats_lock.lock();
        let peak = self.peak_speed_bps();
        let biggest = self.lifetime_biggest_bytes.load(Ordering::Acquire);
        let total = self.lifetime_total_bytes.load(Ordering::Acquire);
        let count = self.lifetime_completed_count.load(Ordering::Acquire);
        match self.db.save_lifetime_stats(peak, biggest, total, count) {
            Ok(()) => {
                self.persisted_peak_speed_bps
                    .store(peak.to_bits(), Ordering::Release);
            }
            Err(err) => {
                warn!(error = %err, "Failed to persist lifetime personal records to SQLite");
            }
        }
    }

    pub(crate) fn record_completed_transfer_stats(&self, transfer_bytes: u64) {
        self.lifetime_biggest_bytes
            .fetch_max(transfer_bytes, Ordering::AcqRel);
        let mut cur_total = self.lifetime_total_bytes.load(Ordering::Acquire);
        loop {
            let next = cur_total.saturating_add(transfer_bytes);
            match self.lifetime_total_bytes.compare_exchange_weak(
                cur_total,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur_total = actual,
            }
        }
        self.lifetime_completed_count.fetch_add(1, Ordering::AcqRel);
        self.persist_lifetime_stats();
    }

    pub(crate) fn record_peak_speed_bps(&self, speed_bps: f64) {
        if !speed_bps.is_finite() || speed_bps <= 0.0 {
            return;
        }
        let mut beat_peak = false;
        let mut cur_bits = self.peak_speed_bps.load(Ordering::Relaxed);
        loop {
            let cur = f64::from_bits(cur_bits);
            if speed_bps <= cur {
                break;
            }
            match self.peak_speed_bps.compare_exchange_weak(
                cur_bits,
                speed_bps.to_bits(),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    beat_peak = true;
                    break;
                }
                Err(next_bits) => cur_bits = next_bits,
            }
        }
        if beat_peak {
            let persisted = f64::from_bits(self.persisted_peak_speed_bps.load(Ordering::Acquire));
            if persisted <= 0.0 || speed_bps >= persisted * 1.01 {
                self.persist_lifetime_stats();
            }
        }
    }

    pub(crate) fn persist_download(&self, item: &DownloadItem, allow_resurrect: bool) {
        if let Err(err) = self.db.upsert_download(item, allow_resurrect) {
            warn!(
                download_id = %item.id,
                error = %err,
                "Failed to persist download state to SQLite"
            );
        }
    }

    pub(crate) fn persist_downloads_batch(&self, items: &[DownloadItem]) {
        if items.is_empty() {
            return;
        }
        if let Err(err) = self.db.upsert_downloads_batch(items, false) {
            warn!(
                count = items.len(),
                error = %err,
                "Failed to batch-persist download state to SQLite"
            );
        }
    }

    pub(crate) fn persist_download_progress(&self, item: &DownloadItem) {
        if let Err(err) = self.db.update_download_progress(item) {
            warn!(
                download_id = %item.id,
                error = %err,
                "Failed to persist download progress to SQLite"
            );
        }
    }

    pub(crate) fn persist_delete_download(&self, id: &str) {
        if let Err(err) = self.db.delete_download(id) {
            warn!(
                download_id = %id,
                error = %err,
                "Failed to delete download row from SQLite"
            );
        }
    }

    pub(crate) fn persist_settings(&self, settings: &AppSettings) -> Result<()> {
        if let Err(err) = self.db.save_settings(settings) {
            warn!(error = %err, "Failed to persist settings to SQLite");
            return Err(err);
        }
        Ok(())
    }

    /// Return cached `(free_bytes, total_bytes)` for `dl_dir` in O(1), asynchronously
    /// scheduling a `spawn_blocking` refresh at most once every [`DISK_USAGE_CACHE_TTL`] (5s)
    /// or immediately when `download_dir` changes.
    pub(crate) fn cached_disk_usage(&self, dl_dir: &str) -> (u64, u64) {
        let mut needs_refresh = false;
        let cached = {
            let guard = self.disk_usage_cache.lock();
            match guard.as_ref() {
                Some((dir, free, total, updated_at)) if dir == dl_dir => {
                    if updated_at.elapsed() >= DISK_USAGE_CACHE_TTL {
                        needs_refresh = true;
                    }
                    (*free, *total)
                }
                _ => {
                    needs_refresh = true;
                    (0, 0)
                }
            }
        };
        if needs_refresh {
            self.trigger_disk_usage_refresh(dl_dir);
        }
        cached
    }

    pub(crate) fn trigger_disk_usage_refresh(&self, dl_dir: &str) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let Some(rt) = self.runtime_handle() else {
            // No Tokio runtime attached (sync-only caller/test): refresh once directly.
            if !self.disk_usage_refreshing.swap(true, Ordering::AcqRel) {
                let (free, total) = disk_usage(Path::new(dl_dir)).unwrap_or((0, 0));
                if self.settings.read().download_dir == dl_dir {
                    *self.disk_usage_cache.lock() =
                        Some((dl_dir.to_string(), free, total, Instant::now()));
                }
                self.disk_usage_refreshing.store(false, Ordering::Release);
            }
            return;
        };
        if self.disk_usage_refreshing.swap(true, Ordering::AcqRel) {
            return;
        }
        let initial_dir = dl_dir.to_string();
        let cache = Arc::clone(&self.disk_usage_cache);
        let refreshing = Arc::clone(&self.disk_usage_refreshing);
        let settings = Arc::clone(&self.settings);
        let shutting_down = Arc::clone(&self.shutting_down);
        let weak_self = self.self_weak.get().cloned();
        rt.spawn_blocking(move || {
            struct Reset(Arc<AtomicBool>);
            impl Drop for Reset {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let reset = Reset(refreshing);
            let mut target_dir = initial_dir;
            let mut updated_dir: Option<String> = None;
            for _ in 0..4 {
                if shutting_down.load(Ordering::Acquire) {
                    break;
                }
                let (free, total) = disk_usage(Path::new(&target_dir)).unwrap_or((0, 0));
                let cur_dir = settings.read().download_dir.clone();
                if cur_dir == target_dir {
                    *cache.lock() = Some((target_dir.clone(), free, total, Instant::now()));
                    updated_dir = Some(target_dir);
                    break;
                }
                target_dir = cur_dir;
            }
            drop(reset);
            if !shutting_down.load(Ordering::Acquire)
                && let Some(eng) = weak_self.and_then(|w| w.upgrade())
            {
                let latest_dir = settings.read().download_dir.clone();
                if updated_dir.as_deref() != Some(latest_dir.as_str()) {
                    eng.trigger_disk_usage_refresh(&latest_dir);
                } else if eng.event_tx.receiver_count() > 0 {
                    eng.emit_downloads_updated(false);
                }
            }
        });
    }

    /// Synchronize the OS idle-sleep inhibitor with `active_count` (`Downloading | Extracting | Seeding`):
    /// acquires on `0 -> >0` (off-Tokio via `spawn_blocking`) and releases immediately on `>0 -> 0`
    /// or during shutdown.
    pub(crate) fn sync_sleep_inhibitor(&self, active_count: usize) {
        if active_count == 0 || self.shutting_down.load(Ordering::Acquire) {
            let prev = self.sleep_inhibitor.lock().take();
            drop(prev);
            return;
        }
        if self.sleep_inhibitor.lock().is_some() {
            return;
        }
        if self.sleep_inhibitor_acquiring.swap(true, Ordering::AcqRel) {
            return;
        }
        struct SleepAcquireReset(Arc<AtomicBool>);
        impl Drop for SleepAcquireReset {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        if let Some(rt) = self.runtime_handle() {
            let slot = Arc::clone(&self.sleep_inhibitor);
            let acquiring = Arc::clone(&self.sleep_inhibitor_acquiring);
            let downloads = Arc::clone(&self.downloads);
            let shutting_down = Arc::clone(&self.shutting_down);
            rt.spawn_blocking(move || {
                let reset = SleepAcquireReset(acquiring);
                if shutting_down.load(Ordering::Acquire) {
                    return;
                }
                let mut guard_opt = Some(SleepInhibitor::acquire("AetherDL active downloads"));
                {
                    // Acquire `downloads.read()` BEFORE `slot.lock()` to strictly preserve
                    // global `downloads -> *` lock ordering across the engine.
                    let dl_guard = downloads.read();
                    let mut lock = slot.lock();
                    if lock.is_none()
                        && !shutting_down.load(Ordering::Acquire)
                        && dl_guard.values().any(|d| d.status.is_active())
                    {
                        *lock = guard_opt.take();
                    }
                }
                drop(reset);
                drop(guard_opt);
            });
        } else {
            let reset = SleepAcquireReset(Arc::clone(&self.sleep_inhibitor_acquiring));
            let mut guard_opt = Some(SleepInhibitor::acquire("AetherDL active downloads"));
            {
                let dl_guard = self.downloads.read();
                let mut lock = self.sleep_inhibitor.lock();
                if lock.is_none()
                    && !self.shutting_down.load(Ordering::Acquire)
                    && dl_guard.values().any(|d| d.status.is_active())
                {
                    *lock = guard_opt.take();
                }
            }
            drop(reset);
            drop(guard_opt);
        }
    }

    pub(crate) fn refresh_sleep_inhibitor(&self) {
        let active = self
            .downloads
            .read()
            .values()
            .filter(|d| d.status.is_active())
            .count();
        self.sync_sleep_inhibitor(active);
    }

    /// Number of currently registered active download workers.
    pub fn active_worker_count(&self) -> usize {
        self.coord.lock().active_worker_count()
    }

    /// True if `id` currently has an active worker registered.
    pub fn has_active_worker(&self, id: &str) -> bool {
        self.coord.lock().has_worker(id)
    }

    /// Number of multi-part archive sets currently holding an extraction barrier.
    pub fn extracting_set_count(&self) -> usize {
        self.coord.lock().extracting_sets.len()
    }

    /// True if a `stop_seeding` flag is currently pending for `id`.
    pub fn has_stop_seed_flag(&self, id: &str) -> bool {
        self.coord.lock().has_stop_seed(id)
    }

    /// Attach the Tokio runtime handle used when synchronous UI callbacks invoke engine methods
    /// off the Tokio worker threads (e.g., from Slint's main GUI thread).
    pub fn set_runtime_handle(&self, handle: tokio::runtime::Handle) {
        *self.rt_handle.write() = Some(handle);
    }

    pub(crate) fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.rt_handle.read().clone())
    }

    /// Subscribe to the live [`EngineEvent`] broadcast channel.
    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.event_tx.subscribe()
    }

    /// Subscribe to a lossless unbounded channel carrying imperative UI events
    /// (`Toast`, `ArchivePasswordDetected`, `Notification`) that must never be dropped
    /// if the broadcast channel lags.
    pub fn subscribe_imperative(&self) -> mpsc::UnboundedReceiver<EngineEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut senders = self.imperative_tx.write();
        senders.retain(|s| !s.is_closed());
        senders.push(tx);
        rx
    }

    /// Return a current UI-ready snapshot of configured proxies and pool summary.
    pub fn proxies_snapshot(&self) -> (Vec<ProxyUiStatus>, ProxySummary) {
        let settings = self.settings.read().clone();
        (
            self.proxies.get_ui_list(),
            self.proxies.get_summary(&settings),
        )
    }

    /// Return the current capture browser activity state for UI resynchronization.
    pub fn capture_status(&self) -> CaptureActivity {
        self.capture.current_activity()
    }

    /// Central event dispatcher: fans out imperative events to every lossless subscriber
    /// AND broadcasts every event to [`Self::event_tx`].
    pub(crate) fn emit(&self, ev: EngineEvent) {
        if matches!(
            ev,
            EngineEvent::Toast { .. }
                | EngineEvent::ArchivePasswordDetected { .. }
                | EngineEvent::Notification { .. }
        ) {
            let mut senders = self.imperative_tx.write();
            senders.retain(|tx| tx.send(ev.clone()).is_ok());
        }
        let _ = self.event_tx.send(ev);
    }

    // ── Startup & Background Scheduler / Telemetry Ticker ──────────────────

    /// Start background tasks: optional startup local proxy scan and the 500ms
    /// scheduler, quota auto-resume, and speed telemetry ticker. Idempotent.
    pub fn start_background_tasks(self: &Arc<Self>) {
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            *self.rt_handle.write() = Some(h);
        }
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let Some(rt) = self.runtime_handle() else {
            warn!(
                "start_background_tasks called without an active or attached Tokio runtime handle; skipping startup"
            );
            return;
        };
        if self.bg_started.swap(true, Ordering::SeqCst) {
            return;
        }

        // Sync limiter to loaded settings
        let (speed_kbps, auto_scan) = {
            let s = self.settings.read();
            (s.speed_limit_kbps, s.auto_discover_local_proxies)
        };
        self.limiter.set_limit_kbps(speed_kbps);

        // Optional non-blocking startup local proxy scan
        let skip_scan = std::env::var("AETHER_DISABLE_STARTUP_PROXY_SCAN")
            .ok()
            .as_deref()
            == Some("1");
        if auto_scan && !skip_scan {
            let eng = Arc::clone(self);
            let scan_handle = rt.spawn(async move {
                if eng.shutting_down.load(Ordering::Acquire) {
                    return;
                }
                let found = eng.proxies.discover_local_proxies().await;
                if !found.is_empty() && !eng.shutting_down.load(Ordering::Acquire) {
                    eng.emit_proxies_updated();
                    eng.scheduler_notify.notify_one();
                }
            });
            *self.proxy_scan_handle.lock() = Some(scan_handle);
        }

        // 500ms scheduler & telemetry loop
        let eng = Arc::clone(self);
        let handle = rt.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            // Immediately schedule any pre-existing queued downloads on startup
            eng.schedule_queued_downloads();
            eng.emit_downloads_updated(true);

            loop {
                if eng.shutting_down.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    _ = interval.tick() => {
                        if eng.shutting_down.load(Ordering::Acquire) {
                            break;
                        }
                        eng.run_telemetry_and_scheduler_tick();
                    }
                    _ = eng.scheduler_notify.notified() => {
                        if eng.shutting_down.load(Ordering::Acquire) {
                            break;
                        }
                        eng.reconcile_quota_auto_resume();
                        eng.schedule_queued_downloads();
                        eng.emit_downloads_updated(false);
                    }
                }
            }
        });
        *self.ticker_handle.lock() = Some(handle);
    }

    /// Execute one 500ms telemetry, stall-decay, quota auto-resume, and scheduling tick.
    pub(crate) fn run_telemetry_and_scheduler_tick(self: &Arc<Self>) {
        let now_inst = Instant::now();
        let stall_cutoff = Duration::from_millis(2500);

        // 1. Decay stalled live speeds and aggregate total speed
        let mut total_speed = 0.0f64;
        let mut active_count = 0usize;
        let mut any_active_or_cooling = false;
        {
            let mut map = self.downloads.write();
            let coord = self.coord.lock();
            for item in map.values_mut() {
                match item.status {
                    DownloadStatus::Downloading => {
                        active_count += 1;
                        any_active_or_cooling = true;
                        let stalled = coord
                            .last_progress_at(&item.id)
                            .map(|t| now_inst.saturating_duration_since(t) >= stall_cutoff)
                            .unwrap_or(false);
                        if stalled {
                            item.speed_bps = 0.0;
                            item.eta_seconds = 0;
                        } else if item.speed_bps.is_finite() && item.speed_bps > 0.0 {
                            total_speed += item.speed_bps;
                        }
                    }
                    DownloadStatus::Seeding => {
                        active_count += 1;
                        any_active_or_cooling = true;
                        let stalled = coord
                            .last_progress_at(&item.id)
                            .map(|t| now_inst.saturating_duration_since(t) >= stall_cutoff)
                            .unwrap_or(false);
                        if stalled {
                            item.upload_bps = 0.0;
                        }
                    }
                    DownloadStatus::Extracting => {
                        active_count += 1;
                        any_active_or_cooling = true;
                    }
                    DownloadStatus::Paused if item.quota_reset_at > 0.0 => {
                        any_active_or_cooling = true;
                    }
                    _ => {}
                }
            }
        }

        // 2. Update 60-sample speed history & lock-free peak speed
        let speed_history_nonzero = {
            let mut hist = self.speed_history.lock();
            let had_nonzero = hist.iter().any(|&v| v > 0.0);
            while hist.len() >= SPEED_HISTORY_LEN {
                hist.pop_front();
            }
            hist.push_back(total_speed);
            had_nonzero || hist.iter().any(|&v| v > 0.0)
        };
        self.record_peak_speed_bps(total_speed);

        // 3. Pop expired quota cooldowns in O(active) (0 SQLite queries unless any expired)
        //    and auto-resume eligible items
        let expired_any = self.quotas.pop_expired_cooldowns_if_any();
        let woke_any = self.reconcile_quota_auto_resume();

        // 4. Schedule queued downloads up to `max_concurrent` (excluding `seeding`)
        let started_any = self.schedule_queued_downloads();
        if started_any {
            self.refresh_sleep_inhibitor();
        } else {
            self.sync_sleep_inhibitor(active_count);
        }

        // 5. Emit DownloadsUpdated cleanly (O(active), 0 SQLite queries when idle):
        //    - on state transitions
        //    - while any download is active or cooling
        //    - while speed_history still has non-zero samples (so sparkline decays cleanly to 0)
        //    - while any host quota is cooling down (or just transitioned off cooldown)
        let quota_cooling_or_transitioned = self.event_tx.receiver_count() > 0
            && (expired_any
                || self.had_active_cooldowns.load(Ordering::Acquire)
                || self.quotas.has_active_cooldowns());
        if woke_any
            || started_any
            || expired_any
            || any_active_or_cooling
            || total_speed > 0.0
            || speed_history_nonzero
            || quota_cooling_or_transitioned
        {
            self.emit_downloads_updated(woke_any || started_any || expired_any);
        }
    }

    /// Compute the effective candidate route IDs for quota/auto-resume evaluation on `item`,
    /// mirroring [`ProxyManager::pick_route`] verbatim so global-cap hosts, `proxy_hosts_filter`-
    /// excluded hosts, and loopback/Debrid-bypassed items never enter 1-second quota retry loops
    /// or falsely fail-closed under `always_proxy`.
    pub(crate) fn effective_quota_routes_for_item(
        settings: &AppSettings,
        all_candidates: &[String],
        item: &DownloadItem,
        hk: &str,
    ) -> (Vec<String>, bool) {
        let target_url = if item.resolved_url.starts_with("http://")
            || item.resolved_url.starts_with("https://")
        {
            item.resolved_url.as_str()
        } else {
            item.url.as_str()
        };
        let debrid_configured =
            settings.debrid_provider != "none" && !settings.debrid_api_key.trim().is_empty();
        let is_debrid = item.quality_label == "Debrid Direct"
            || (debrid_configured && is_debrid_cdn_url(target_url));
        if is_loopback_url(target_url) || (is_debrid && settings.proxy_bypass_debrid) {
            return (vec!["direct".into()], false);
        }
        if settings.proxy_mode.eq_ignore_ascii_case("always_proxy") {
            return (all_candidates.to_vec(), all_candidates.is_empty());
        }
        let ip_scoped = hk.is_empty() || is_ip_scoped_quota_host(hk);
        let allow_proxies = settings.proxy_mode.eq_ignore_ascii_case("auto_rotate")
            && ip_scoped
            && ProxyManager::matches_hosts_filter(settings, target_url, hk);
        let filtered = all_candidates
            .iter()
            .filter(|rid| match rid.as_str() {
                "direct" => true,
                "direct_ipv6" | "direct_ipv4" => ip_scoped,
                _ => allow_proxies,
            })
            .cloned()
            .collect();
        (filtered, false)
    }

    /// Wake quota-paused downloads whose earliest effective candidate route cooldown has expired.
    /// Under `always_proxy`, keeps non-bypassed items paused whenever 0 healthy proxies exist (fail-closed).
    pub fn reconcile_quota_auto_resume(&self) -> bool {
        let has_cooling_items = {
            let map = self.downloads.read();
            map.values()
                .any(|item| item.status == DownloadStatus::Paused && item.quota_reset_at > 0.0)
        };
        if !has_cooling_items {
            return false;
        }

        let settings = self.settings.read().clone();
        let now = unix_now_f64();
        let all_candidates = self.proxies.candidate_route_ids(&settings);

        let mut woke_any = false;

        {
            let mut map = self.downloads.write();
            let mut to_persist: Vec<DownloadItem> = Vec::new();
            for item in map.values_mut() {
                if item.status != DownloadStatus::Paused || item.quota_reset_at <= 0.0 {
                    continue;
                }
                let target_url = if item.resolved_url.starts_with("http://")
                    || item.resolved_url.starts_with("https://")
                {
                    item.resolved_url.as_str()
                } else {
                    item.url.as_str()
                };
                let eff_hk = if !item.host_key.is_empty() {
                    item.host_key.clone()
                } else {
                    let h1 = host_key_from_url(target_url);
                    if h1.is_empty() {
                        host_key_from_url(&item.url)
                    } else {
                        h1
                    }
                };

                let (routes, fail_closed) = Self::effective_quota_routes_for_item(
                    &settings,
                    &all_candidates,
                    item,
                    &eff_hk,
                );
                if fail_closed {
                    // Fail-closed: never auto-resume when 0 healthy proxies are available!
                    continue;
                }

                let earliest = if !eff_hk.is_empty() {
                    self.quotas.get_earliest_cooldown(&eff_hk, &routes)
                } else if item.quota_reset_at > now {
                    item.quota_reset_at
                } else {
                    0.0
                };

                if earliest == 0.0 || earliest <= now {
                    if settings.quota_auto_resume {
                        item.status = DownloadStatus::Queued;
                        item.quota_reset_at = 0.0;
                        item.error.clear();
                        to_persist.push(item.clone());
                        woke_any = true;
                    } else if item.quota_reset_at <= now {
                        item.quota_reset_at = 0.0;
                        to_persist.push(item.clone());
                    }
                } else if (item.quota_reset_at - earliest).abs() >= 1.0 {
                    item.quota_reset_at = earliest;
                    to_persist.push(item.clone());
                }
            }
            if !to_persist.is_empty() {
                self.persist_downloads_batch(&to_persist);
            }
        }

        woke_any
    }

    /// Launch queued downloads up to `settings.max_concurrent` (excluding `Seeding` items
    /// from the concurrent download slot cap).
    pub(crate) fn schedule_queued_downloads(self: &Arc<Self>) -> bool {
        if self.shutting_down.load(Ordering::Acquire) {
            return false;
        }
        let Some(rt) = self.runtime_handle() else {
            warn!(
                "schedule_queued_downloads called without a Tokio runtime handle; keeping queued items queued"
            );
            return false;
        };
        let max_conc = self.settings.read().max_concurrent.clamp(1, 10) as usize;
        let mut to_launch: Vec<(String, WorkerRegistration)> = Vec::new();

        {
            let mut map = self.downloads.write();
            if self.shutting_down.load(Ordering::Acquire) {
                return false;
            }
            // Explicitly exclude `Seeding` (and `Extracting`) from concurrent download slot cap!
            let active_dl_slots = map
                .values()
                .filter(|d| d.status == DownloadStatus::Downloading)
                .count();
            if active_dl_slots >= max_conc {
                return false;
            }
            let avail = max_conc - active_dl_slots;

            let mut queued: Vec<(i32, f64, String)> = map
                .values()
                .filter(|d| d.status == DownloadStatus::Queued)
                .map(|d| (d.priority, d.created_at, d.id.clone()))
                .collect();
            // Highest priority first, FIFO within equal priority (tie-break by id ASC)
            queued.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
                    .then_with(|| a.2.cmp(&b.2))
            });

            let mut to_persist: Vec<DownloadItem> = Vec::with_capacity(avail);
            for (_, _, id) in queued.into_iter().take(avail) {
                if let Some(item) = map.get_mut(&id) {
                    item.status = DownloadStatus::Downloading;
                    item.error.clear();
                    item.quota_reset_at = 0.0;
                    to_persist.push(item.clone());
                    let reg = self.register_worker_task(&id);
                    to_launch.push((id, reg));
                }
            }
            if !to_persist.is_empty() {
                self.persist_downloads_batch(&to_persist);
            }
        }

        let launched = !to_launch.is_empty();
        if launched {
            self.sync_sleep_inhibitor(to_launch.len());
        }
        for (id, reg) in to_launch {
            let eng = Arc::clone(self);
            rt.spawn(async move {
                eng.run_download_worker(id, reg).await;
            });
        }
        launched
    }

    /// Register a new primary download worker for `id`, returning its generation ID,
    /// tokens, instant wakeup notifiers, exit guard, and exit signals of any prior
    /// still-exiting tasks for `id`.
    pub(crate) fn register_worker_task(&self, id: &str) -> WorkerRegistration {
        let run_id = self.next_run_id.fetch_add(1, Ordering::SeqCst);
        self.coord.lock().register_worker_task(id, run_id)
    }

    /// Register a tracked auxiliary task (e.g. `set_archive_password` extraction) for `id`
    /// so `remove_download` and `shutdown` can cancel and await it cleanly.
    #[cfg(test)]
    pub(crate) fn register_auxiliary_task(
        &self,
        id: &str,
    ) -> (u64, CancelToken, CancelToken, Arc<Notify>, ExitGuard) {
        let run_id = self.next_run_id.fetch_add(1, Ordering::SeqCst);
        let (pt, ct, cn, eg) = self.coord.lock().register_auxiliary_task(id, run_id);
        (run_id, pt, ct, cn, eg)
    }

    /// Register cooperative pause/cancel tokens for a live `webkit` browser-stream download
    /// (without registering an `active_tasks` barrier until staging-finish extraction starts).
    #[cfg(test)]
    pub(crate) fn register_browser_stream_tokens(
        &self,
        id: &str,
    ) -> (u64, CancelToken, CancelToken) {
        let run_id = self.next_run_id.fetch_add(1, Ordering::SeqCst);
        let (pt, ct) = self.coord.lock().register_browser_stream_tokens(id, run_id);
        (run_id, pt, ct)
    }

    pub(crate) fn unregister_active_task(&self, id: &str, run_id: u64) {
        self.coord.lock().unregister_active_task(id, run_id);
    }

    /// Signal cancel & pause on every live task belonging to `id` (with instant `Notify`
    /// wakeups) and return their exit barriers. Unfinished handles remain registered in
    /// `CoordinatorState` until their `ActiveTaskGuard` drops so `shutdown`,
    /// `is_transfer_running`, and subsequent cancel/register calls keep visibility.
    #[cfg(test)]
    pub(crate) fn cancel_all_tasks_for(&self, id: &str) -> Vec<ExitSignal> {
        self.coord.lock().cancel_all_tasks_for(id)
    }

    pub(crate) fn is_current_worker(&self, id: &str, run_id: u64) -> bool {
        self.coord.lock().is_current_worker(id, run_id)
    }

    pub(crate) fn claim_io_owner(&self, id: &str, run_id: u64) {
        self.coord.lock().claim_io_owner(id, run_id);
    }

    pub(crate) fn is_io_owner(&self, id: &str, run_id: u64) -> bool {
        self.coord.lock().is_io_owner(id, run_id)
    }

    pub(crate) fn release_io_owner(&self, id: &str, run_id: u64) {
        self.coord.lock().release_io_owner(id, run_id);
    }

    pub(crate) fn cleanup_worker_tokens(&self, id: &str, run_id: u64) {
        self.coord.lock().cleanup_worker_tokens(id, run_id);
    }

    // ── Snapshots & Event Emission ─────────────────────────────────────────

    /// Build a sanitized [`EngineSnapshot`] ordered by `(priority DESC, created_at DESC)`.
    pub fn snapshot(&self) -> EngineSnapshot {
        let mut items: Vec<DownloadItem> = {
            let map = self.downloads.read();
            map.values().map(DownloadItem::sanitized_for_ui).collect()
        };
        items.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| {
                    b.created_at
                        .partial_cmp(&a.created_at)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut total_speed_bps = 0.0f64;
        let mut active_count = 0usize;
        let mut queued_count = 0usize;
        for it in &items {
            if it.status == DownloadStatus::Downloading {
                total_speed_bps += it.speed_bps.max(0.0);
            }
            if it.status.is_active() {
                active_count += 1;
            } else if it.status == DownloadStatus::Queued {
                queued_count += 1;
            }
        }

        let speed_history: Vec<f64> = self.speed_history.lock().iter().copied().collect();
        let peak_speed_bps = self.peak_speed_bps();
        let lifetime_biggest_bytes = self.lifetime_biggest_bytes();
        let lifetime_total_bytes = self.lifetime_total_bytes();
        let lifetime_completed_count = self.lifetime_completed_count();
        let quotas = self.quotas.get_snapshot();

        let dl_dir = self.settings.read().download_dir.clone();
        let (disk_free_bytes, disk_total_bytes) = self.cached_disk_usage(&dl_dir);

        EngineSnapshot {
            downloads: items,
            total_speed_bps,
            peak_speed_bps,
            active_count,
            queued_count,
            speed_history,
            quotas,
            disk_free_bytes,
            disk_total_bytes,
            lifetime_biggest_bytes,
            lifetime_total_bytes,
            lifetime_completed_count,
        }
    }

    /// Return a single sanitized [`DownloadItem`] snapshot by `id`, if present.
    pub fn get_download(&self, id: &str) -> Option<DownloadItem> {
        self.downloads
            .read()
            .get(id)
            .map(DownloadItem::sanitized_for_ui)
    }

    /// Build a sanitized [`GrabberSnapshot`] suitable for crossing to UI frontends
    /// (strips `extra_headers`, raw `torrent-b64://` blobs, and redacts any secrets in errors).
    pub fn grabber_snapshot(&self) -> GrabberSnapshot {
        let items = self
            .grabbed
            .read()
            .iter()
            .map(|g| {
                let mut copy = g.clone();
                copy.extra_headers.clear();
                if copy.resolved_url.starts_with("torrent-b64://") {
                    copy.resolved_url.clear();
                }
                if !copy.error.is_empty() {
                    copy.error = self.redact_error(&copy.error, None);
                }
                copy.route_label = clean_route_label(&copy.route_id, &copy.route_label);
                copy
            })
            .collect();
        GrabberSnapshot {
            items,
            analyzing_count: self.analyzing_count.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn emit_downloads_updated(&self, force: bool) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        if self.event_tx.receiver_count() == 0 {
            self.refresh_sleep_inhibitor();
            return;
        }
        let snap = self.snapshot();
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        self.sync_sleep_inhibitor(snap.active_count);
        let sig = compute_snapshot_fingerprint(&snap);
        {
            let mut last = self.last_emitted_sig.lock();
            if !force && *last == Some(sig) {
                return;
            }
            // Always update the cached fingerprint, including when `force == true`,
            // so the immediately following periodic tick deduplicates cleanly.
            *last = Some(sig);
        }
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        self.had_active_cooldowns.store(
            snap.quotas.active_route_cooldowns > 0 || snap.quotas.active_cooldowns > 0,
            Ordering::Release,
        );
        self.emit(EngineEvent::DownloadsUpdated(snap));
    }

    pub(crate) fn emit_grabber_updated(&self) {
        self.grabber_emit_dirty.store(false, Ordering::Release);
        *self.last_grabber_emit_at.lock() = Some(Instant::now());
        self.emit(EngineEvent::GrabberUpdated(self.grabber_snapshot()));
    }

    /// Coalesced `GrabberUpdated` emitter for high-volume background link analysis:
    /// flushes immediately when `analyzing_count == 0`, otherwise batches updates to
    /// at most once per [`GRABBER_COALESCE_INTERVAL`] so bulk pastes never flood the
    /// broadcast channel.
    pub(crate) fn emit_grabber_updated_coalesced(self: &Arc<Self>) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        if self.analyzing_count.load(Ordering::Acquire) == 0 {
            self.emit_grabber_updated();
            return;
        }
        let should_emit_now = {
            let mut last = self.last_grabber_emit_at.lock();
            let due = last
                .map(|t| t.elapsed() >= GRABBER_COALESCE_INTERVAL)
                .unwrap_or(true);
            if due {
                *last = Some(Instant::now());
            }
            due
        };
        if should_emit_now {
            self.grabber_emit_dirty.store(false, Ordering::Release);
            self.emit(EngineEvent::GrabberUpdated(self.grabber_snapshot()));
            return;
        }

        self.grabber_emit_dirty.store(true, Ordering::Release);
        if !self.grabber_emit_scheduled.swap(true, Ordering::AcqRel) {
            if let Some(rt) = self.runtime_handle() {
                let eng = Arc::clone(self);
                rt.spawn(async move {
                    tokio::time::sleep(GRABBER_COALESCE_INTERVAL).await;
                    eng.grabber_emit_scheduled.store(false, Ordering::Release);
                    if eng.grabber_emit_dirty.swap(false, Ordering::AcqRel)
                        && !eng.shutting_down.load(Ordering::Acquire)
                    {
                        eng.emit_grabber_updated();
                    }
                });
            } else {
                self.grabber_emit_dirty.store(false, Ordering::Release);
                self.grabber_emit_scheduled.store(false, Ordering::Release);
            }
        }
    }

    pub(crate) fn emit_proxies_updated(&self) {
        let (proxies, summary) = self.proxies_snapshot();
        self.emit(EngineEvent::ProxiesUpdated { proxies, summary });
    }

    pub(crate) fn emit_toast(
        &self,
        kind: impl Into<String>,
        title: impl Into<String>,
        message: impl Into<String>,
        persistent: bool,
        action_hint: impl Into<String>,
    ) {
        self.emit(EngineEvent::Toast {
            kind: kind.into(),
            title: title.into(),
            message: message.into(),
            persistent,
            action_hint: action_hint.into(),
        });
    }

    pub(crate) fn emit_notification(&self, title: impl Into<String>, body: impl Into<String>) {
        let t = title.into();
        let b = body.into();
        self.emit(EngineEvent::Notification {
            title: t.clone(),
            body: b.clone(),
        });
        if self.settings.read().notifications && !self.shutting_down.load(Ordering::Relaxed) {
            send_desktop_notification(&t, &b);
        }
    }

    pub(crate) fn redact_error(&self, raw: &str, extra_secret: Option<&str>) -> String {
        let mut secrets = Vec::new();
        if let Some(s) = extra_secret
            && !s.is_empty()
        {
            secrets.push(s.to_string());
        }
        let deb_key = self.settings.read().debrid_api_key.clone();
        if !deb_key.trim().is_empty() {
            secrets.push(deb_key);
        }
        for p in self.proxies.list_entries() {
            if !p.password.is_empty() {
                secrets.push(p.password);
            }
        }
        redact_proxy_secrets(raw, &secrets)
    }

    // ── Queue & Item Controls ──────────────────────────────────────────────

    /// Enqueue one or more [`DownloadItem`]s into memory & SQLite and wake the scheduler.
    pub fn enqueue_items(self: &Arc<Self>, mut items: Vec<DownloadItem>) -> Result<Vec<String>> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(anyhow!("AetherEngine is shutting down"));
        }
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let settings = self.settings.read().clone();

        // Pre-canonicalize all distinct `save_dir` paths AND materialize any `torrent-b64://`
        // payloads onto disk strictly OUTSIDE `downloads.write()` so the global write lock is
        // never held during disk I/O or base64 decoding.
        let mut distinct_dirs: HashSet<String> = {
            let map = self.downloads.read();
            map.values().map(|d| d.save_dir.clone()).collect()
        };
        let mut newly_written_torrents: Vec<String> = Vec::new();
        for item in &mut items {
            if item.id.trim().is_empty() {
                item.id = new_short_id();
            }
            if item.save_dir.trim().is_empty() {
                item.save_dir = settings.download_dir.clone();
            }
            item.filename = sanitize_filename(&item.filename);
            if item.host_key.is_empty() {
                let probe_u = if item.resolved_url.starts_with("http") {
                    &item.resolved_url
                } else {
                    &item.url
                };
                item.host_key = host_key_from_url(probe_u);
            }
            // Persist torrent-b64:// to compact private torrent-file:// outside downloads.write()
            if item.engine == "torrent"
                && item.resolved_url.starts_with("torrent-b64://")
                && let Some(b64) = item.resolved_url.strip_prefix("torrent-b64://")
            {
                use base64::Engine as _;
                if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
                    && let Ok(tf) =
                        aether_resolvers::bencode::save_torrent_bytes_to_disk(&raw, "", false)
                {
                    item.resolved_url = tf.clone();
                    newly_written_torrents.push(tf);
                }
            }
            distinct_dirs.insert(item.save_dir.clone());
        }
        let mut dir_cache: HashMap<String, String> = HashMap::with_capacity(distinct_dirs.len());
        for raw_dir in distinct_dirs {
            let norm = normalized_save_dir_key(Path::new(&raw_dir));
            dir_cache.insert(raw_dir, norm);
        }

        let mut ids = Vec::with_capacity(items.len());
        let batch_res: Result<()> = {
            let mut map = self.downloads.write();
            if self.shutting_down.load(Ordering::Acquire) {
                Err(anyhow!("AetherEngine is shutting down"))
            } else {
                // Build per-directory normalized filename occupancy index once in O(N).
                let mut occupied_by_dir: HashMap<String, HashMap<String, HashSet<String>>> =
                    HashMap::new();
                for existing in map.values() {
                    let dk = normalized_save_dir_key_cached(&mut dir_cache, &existing.save_dir);
                    let nk = normalized_filename_key(&existing.filename);
                    occupied_by_dir
                        .entry(dk)
                        .or_default()
                        .entry(nk)
                        .or_default()
                        .insert(existing.id.clone());
                }

                let mut planned: Vec<DownloadItem> = Vec::with_capacity(items.len());
                let mut planned_prev_keys: HashMap<String, (String, String)> = HashMap::new();
                for mut item in items {
                    let item_dir_path = PathBuf::from(&item.save_dir);
                    let item_dir_key =
                        normalized_save_dir_key_cached(&mut dir_cache, &item.save_dir);
                    let item_name_key = normalized_filename_key(&item.filename);
                    let has_collision = occupied_by_dir
                        .get(&item_dir_key)
                        .and_then(|names| names.get(&item_name_key))
                        .map(|owners| owners.iter().any(|oid| oid != &item.id))
                        .unwrap_or(false);
                    if has_collision {
                        let occupied: HashSet<String> = occupied_by_dir
                            .get(&item_dir_key)
                            .map(|names| {
                                names
                                    .iter()
                                    .filter(|(_, owners)| owners.iter().any(|oid| oid != &item.id))
                                    .map(|(name_k, _)| name_k.clone())
                                    .collect()
                            })
                            .unwrap_or_default();
                        item.filename =
                            unique_filename_avoiding_set(&item_dir_path, &item.filename, &occupied);
                    }
                    let final_name_key = normalized_filename_key(&item.filename);
                    if let Some((prev_dk, prev_nk)) = planned_prev_keys
                        .insert(
                            item.id.clone(),
                            (item_dir_key.clone(), final_name_key.clone()),
                        )
                        .or_else(|| {
                            map.get(&item.id).map(|prev| {
                                (
                                    normalized_save_dir_key_cached(&mut dir_cache, &prev.save_dir),
                                    normalized_filename_key(&prev.filename),
                                )
                            })
                        })
                        && let Some(dir_names) = occupied_by_dir.get_mut(&prev_dk)
                        && let Some(owners) = dir_names.get_mut(&prev_nk)
                    {
                        owners.remove(&item.id);
                        if owners.is_empty() {
                            dir_names.remove(&prev_nk);
                        }
                    }
                    occupied_by_dir
                        .entry(item_dir_key)
                        .or_default()
                        .entry(final_name_key)
                        .or_default()
                        .insert(item.id.clone());
                    planned.push(item);
                }

                // Commit the entire batch in ONE SQLite transaction instead of N sequential commits.
                if let Err(e) = self.db.upsert_downloads_batch(&planned, true) {
                    warn!(
                        count = planned.len(),
                        error = %e,
                        "Failed to batch-persist enqueued downloads to SQLite"
                    );
                    Err(e.into())
                } else {
                    for item in planned {
                        ids.push(item.id.clone());
                        map.insert(item.id.clone(), item);
                    }
                    Ok(())
                }
            }
        };
        if let Err(e) = batch_res {
            for tf in newly_written_torrents {
                self.cleanup_orphan_torrent_file(&tf);
            }
            return Err(e);
        }
        if !ids.is_empty() {
            self.scheduler_notify.notify_one();
            self.schedule_queued_downloads();
            self.emit_downloads_updated(true);
        }
        Ok(ids)
    }

    /// Extract URLs from raw text and either start immediately or stage into LinkGrabber.
    pub fn add_direct_urls(self: &Arc<Self>, text: &str, download_immediately: bool) -> usize {
        self.grab_links_from_text(text, Some(download_immediately))
    }

    /// Pause an active or queued download cleanly (instant `Notify` wakeup + per-GUID
    /// Chromium stream cancellation without disturbing sibling browser streams).
    pub fn pause_download(&self, id: &str) -> bool {
        let mut updated = false;
        let mut cancelled_guids: Vec<String> = Vec::new();
        {
            let mut map = self.downloads.write();
            let is_pausable = map.get(id).is_some_and(|item| {
                matches!(
                    item.status,
                    DownloadStatus::Queued | DownloadStatus::Downloading | DownloadStatus::Seeding
                )
            });
            if is_pausable {
                let is_webkit = map
                    .get(id)
                    .map(|it| it.engine.eq_ignore_ascii_case("webkit"))
                    .unwrap_or(false);
                cancelled_guids = self.coord.lock().pause_download(id, is_webkit);
                if let Some(item) = map.get_mut(id) {
                    item.status = DownloadStatus::Paused;
                    item.speed_bps = 0.0;
                    item.upload_bps = 0.0;
                    item.eta_seconds = 0;
                    self.persist_download(item, false);
                    updated = true;
                }
            }
        }
        if !cancelled_guids.is_empty()
            && let Some(rt) = self.runtime_handle()
        {
            let capture = Arc::clone(&self.capture);
            rt.spawn(async move {
                for guid in cancelled_guids {
                    let _ = capture.cancel_download(&guid).await;
                }
            });
        }
        if updated {
            self.refresh_sleep_inhibitor();
            self.emit_downloads_updated(true);
            self.scheduler_notify.notify_one();
            return true;
        }
        false
    }

    /// Pause multiple downloads in a single batched lock & UI update pass.
    /// Returns the number of downloads transitioned to `Paused`.
    pub fn pause_downloads(&self, ids: &[String]) -> usize {
        if ids.is_empty() {
            return 0;
        }
        let mut seen = HashSet::with_capacity(ids.len());
        let mut count = 0usize;
        let mut cancelled_guids = Vec::new();
        {
            let mut map = self.downloads.write();
            let mut coord = self.coord.lock();
            let mut to_persist: Vec<DownloadItem> = Vec::with_capacity(ids.len());
            for raw_id in ids {
                let id = raw_id.as_str();
                if !seen.insert(id) {
                    continue;
                }
                let is_pausable = map.get(id).is_some_and(|item| {
                    matches!(
                        item.status,
                        DownloadStatus::Queued
                            | DownloadStatus::Downloading
                            | DownloadStatus::Seeding
                    )
                });
                if !is_pausable {
                    continue;
                }
                let is_webkit = map
                    .get(id)
                    .map(|it| it.engine.eq_ignore_ascii_case("webkit"))
                    .unwrap_or(false);
                cancelled_guids.extend(coord.pause_download(id, is_webkit));
                if let Some(item) = map.get_mut(id) {
                    item.status = DownloadStatus::Paused;
                    item.speed_bps = 0.0;
                    item.upload_bps = 0.0;
                    item.eta_seconds = 0;
                    to_persist.push(item.clone());
                    count += 1;
                }
            }
            drop(coord);
            if !to_persist.is_empty() {
                self.persist_downloads_batch(&to_persist);
            }
        }
        if !cancelled_guids.is_empty()
            && let Some(rt) = self.runtime_handle()
        {
            let capture = Arc::clone(&self.capture);
            rt.spawn(async move {
                for guid in cancelled_guids {
                    let _ = capture.cancel_download(&guid).await;
                }
            });
        }
        if count > 0 {
            self.refresh_sleep_inhibitor();
            self.emit_downloads_updated(true);
            self.scheduler_notify.notify_one();
        }
        count
    }

    /// Resume a paused or failed download by re-queuing it.
    pub fn resume_download(self: &Arc<Self>, id: &str) -> bool {
        if self.shutting_down.load(Ordering::Acquire) {
            return false;
        }
        let updated = {
            let mut map = self.downloads.write();
            if let Some(item) = map.get_mut(id)
                && matches!(item.status, DownloadStatus::Paused | DownloadStatus::Failed)
            {
                self.coord.lock().set_stop_seed(id, false);
                item.status = DownloadStatus::Queued;
                item.error.clear();
                item.quota_reset_at = 0.0;
                self.persist_download(item, false);
                true
            } else {
                false
            }
        };
        if updated {
            self.schedule_queued_downloads();
            self.emit_downloads_updated(true);
            self.scheduler_notify.notify_one();
            return true;
        }
        false
    }

    /// Resume multiple paused or failed downloads in a single batched pass.
    /// Returns the number of downloads transitioned to `Queued`.
    pub fn resume_downloads(self: &Arc<Self>, ids: &[String]) -> usize {
        if self.shutting_down.load(Ordering::Acquire) || ids.is_empty() {
            return 0;
        }
        let mut seen = HashSet::with_capacity(ids.len());
        let mut count = 0usize;
        {
            let mut map = self.downloads.write();
            let mut to_persist: Vec<DownloadItem> = Vec::with_capacity(ids.len());
            let mut coord = self.coord.lock();
            for raw_id in ids {
                let id = raw_id.as_str();
                if !seen.insert(id) {
                    continue;
                }
                if let Some(item) = map.get_mut(id)
                    && matches!(item.status, DownloadStatus::Paused | DownloadStatus::Failed)
                {
                    coord.set_stop_seed(id, false);
                    item.status = DownloadStatus::Queued;
                    item.error.clear();
                    item.quota_reset_at = 0.0;
                    to_persist.push(item.clone());
                    count += 1;
                }
            }
            drop(coord);
            if !to_persist.is_empty() {
                self.persist_downloads_batch(&to_persist);
            }
        }
        if count > 0 {
            self.schedule_queued_downloads();
            self.emit_downloads_updated(true);
            self.scheduler_notify.notify_one();
        }
        count
    }

    /// Retry a failed or paused download cleanly.
    pub fn retry_download(self: &Arc<Self>, id: &str) -> bool {
        self.resume_download(id)
    }

    /// Force-start a download immediately, bypassing `settings.max_concurrent`.
    pub fn force_start_download(self: &Arc<Self>, id: &str) -> bool {
        if self.shutting_down.load(Ordering::Acquire) {
            return false;
        }
        let Some(rt) = self.runtime_handle() else {
            warn!(
                download_id = %id,
                "force_start_download called without a Tokio runtime handle; leaving download unchanged"
            );
            return false;
        };
        let reg = {
            let mut map = self.downloads.write();
            if self.shutting_down.load(Ordering::Acquire) {
                return false;
            }
            let Some(item) = map.get_mut(id) else {
                return false;
            };
            if item.status == DownloadStatus::Downloading {
                return true;
            }
            if matches!(
                item.status,
                DownloadStatus::Completed | DownloadStatus::Extracting | DownloadStatus::Seeding
            ) {
                return false;
            }
            self.coord.lock().set_stop_seed(id, false);
            item.status = DownloadStatus::Downloading;
            item.error.clear();
            item.quota_reset_at = 0.0;
            self.persist_download(item, false);
            self.register_worker_task(id)
        };

        self.sync_sleep_inhibitor(1);
        self.emit_downloads_updated(true);
        let eng = Arc::clone(self);
        let dl_id = id.to_string();
        rt.spawn(async move {
            eng.run_download_worker(dl_id, reg).await;
        });
        true
    }

    /// Promote a download to the highest queue priority (`max_priority + 1`), renormalizing
    /// other items if `max_priority` has reached `i32::MAX`.
    pub fn move_to_top(self: &Arc<Self>, id: &str) -> bool {
        let updated = {
            let mut map = self.downloads.write();
            if !map.contains_key(id) {
                false
            } else {
                let max_prio = map.values().map(|d| d.priority).max().unwrap_or(0);
                if max_prio == i32::MAX {
                    let mut shifted: Vec<DownloadItem> = Vec::new();
                    for (k, d) in map.iter_mut() {
                        if k != id && d.priority > i32::MIN {
                            d.priority -= 1;
                            shifted.push(d.clone());
                        }
                    }
                    for d in &shifted {
                        self.persist_download(d, false);
                    }
                    if let Some(item) = map.get_mut(id) {
                        item.priority = i32::MAX;
                        self.persist_download(item, false);
                    }
                    true
                } else if let Some(item) = map.get_mut(id) {
                    item.priority = max_prio.saturating_add(1).max(1);
                    self.persist_download(item, false);
                    true
                } else {
                    false
                }
            }
        };
        if updated {
            self.emit_downloads_updated(true);
            self.scheduler_notify.notify_one();
            return true;
        }
        false
    }

    /// Move a download one position up in queue/display order, persisting priority changes
    /// cleanly to SQLite and emitting `DownloadsUpdated`.
    pub fn move_download_up(&self, id: &str) -> bool {
        self.swap_download_order(id, true)
    }

    /// Move a download one position down in queue/display order, persisting priority changes
    /// cleanly to SQLite and emitting `DownloadsUpdated`.
    pub fn move_download_down(&self, id: &str) -> bool {
        self.swap_download_order(id, false)
    }

    fn swap_download_order(&self, id: &str, move_up: bool) -> bool {
        let changed = {
            let mut map = self.downloads.write();
            let is_reorderable = |status: DownloadStatus| {
                matches!(status, DownloadStatus::Queued | DownloadStatus::Paused)
            };
            let Some(target_status) = map.get(id).map(|d| d.status).filter(|&s| is_reorderable(s))
            else {
                return false;
            };
            let mut order: Vec<(String, i32, f64)> = map
                .values()
                .filter(|d| d.status == target_status)
                .map(|d| (d.id.clone(), d.priority, d.created_at))
                .collect();
            if order.len() < 2 {
                return false;
            }
            // Match `schedule_queued_downloads` & UI `queue_ranks`:
            // `(priority DESC, created_at ASC, id ASC)`.
            order.sort_by(|a, b| {
                b.1.cmp(&a.1)
                    .then_with(|| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
                    .then_with(|| a.0.cmp(&b.0))
            });
            let Some(pos) = order.iter().position(|(oid, _, _)| oid == id) else {
                return false;
            };
            let target_pos = if move_up {
                if pos == 0 {
                    return false;
                }
                pos - 1
            } else {
                if pos + 1 >= order.len() {
                    return false;
                }
                pos + 1
            };

            // Swap the two entries and exchange their priority slots first so swapping two items
            // with distinct priorities does not inflate priority values on repeated up/down moves.
            let prio_pos = order[pos].1;
            let prio_target = order[target_pos].1;
            order.swap(pos, target_pos);
            order[pos].1 = prio_pos;
            order[target_pos].1 = prio_target;

            // Minimal bottom-up pass: bump only conflicting priorities so every adjacent pair
            // satisfies `(priority DESC, created_at ASC, id ASC)` without touching non-reorderable
            // items or renumbering history to `1..=N`.
            for i in (0..order.len() - 1).rev() {
                let next_prio = order[i + 1].1;
                let nat_before = match order[i]
                    .2
                    .partial_cmp(&order[i + 1].2)
                    .unwrap_or(std::cmp::Ordering::Equal)
                {
                    std::cmp::Ordering::Less => true,
                    std::cmp::Ordering::Greater => false,
                    std::cmp::Ordering::Equal => order[i].0 < order[i + 1].0,
                };
                let min_req = if nat_before {
                    next_prio
                } else {
                    next_prio.saturating_add(1)
                };
                if order[i].1 < min_req {
                    order[i].1 = min_req;
                }
            }

            let mut to_persist: Vec<DownloadItem> = Vec::new();
            for (oid, new_prio, _) in &order {
                if let Some(it) = map.get_mut(oid)
                    && it.priority != *new_prio
                {
                    it.priority = *new_prio;
                    to_persist.push(it.clone());
                }
            }
            let any_updated = !to_persist.is_empty();
            if any_updated {
                self.persist_downloads_batch(&to_persist);
            }
            any_updated
        };
        if changed {
            self.emit_downloads_updated(true);
            self.scheduler_notify.notify_one();
        }
        changed
    }

    /// Gracefully stop seeding a completed BitTorrent transfer and finalize it as `Completed`.
    /// Strictly restricted to torrents currently in [`DownloadStatus::Seeding`].
    pub fn stop_seeding(&self, id: &str) -> bool {
        if self.shutting_down.load(Ordering::Acquire) {
            return false;
        }
        let map = self.downloads.read();
        let is_seeding = map
            .get(id)
            .map(|d| d.engine == "torrent" && d.status == DownloadStatus::Seeding)
            .unwrap_or(false);
        if !is_seeding {
            return false;
        }
        self.coord.lock().set_stop_seed(id, true);
        true
    }

    /// Start all eligible downloads: queues `Paused`/`Failed` items while keeping actively
    /// quota-cooling items paused so they respect host timers.
    pub fn start_all(self: &Arc<Self>) -> usize {
        if self.shutting_down.load(Ordering::Acquire) {
            return 0;
        }
        let now = unix_now_f64();
        let settings = self.settings.read().clone();
        let all_candidates = self.proxies.candidate_route_ids(&settings);
        let mut count = 0usize;

        {
            let mut map = self.downloads.write();
            let mut to_persist: Vec<DownloadItem> = Vec::new();
            let mut cleared_stop_seed_ids: Vec<String> = Vec::new();
            for item in map.values_mut() {
                if !matches!(item.status, DownloadStatus::Paused | DownloadStatus::Failed) {
                    continue;
                }
                // Keep actively cooling items paused (and fail-closed under always_proxy with 0 healthy proxies)
                if item.status == DownloadStatus::Paused && item.quota_reset_at > now {
                    let target_url = if item.resolved_url.starts_with("http://")
                        || item.resolved_url.starts_with("https://")
                    {
                        item.resolved_url.as_str()
                    } else {
                        item.url.as_str()
                    };
                    let eff_hk = if !item.host_key.is_empty() {
                        item.host_key.clone()
                    } else {
                        let h1 = host_key_from_url(target_url);
                        if h1.is_empty() {
                            host_key_from_url(&item.url)
                        } else {
                            h1
                        }
                    };
                    let (routes, fail_closed) = Self::effective_quota_routes_for_item(
                        &settings,
                        &all_candidates,
                        item,
                        &eff_hk,
                    );
                    let still_cooling = if fail_closed {
                        true
                    } else if !eff_hk.is_empty() {
                        self.quotas.get_earliest_cooldown(&eff_hk, &routes) > now
                    } else {
                        true
                    };
                    if still_cooling {
                        continue;
                    }
                }
                item.status = DownloadStatus::Queued;
                item.error.clear();
                item.quota_reset_at = 0.0;
                cleared_stop_seed_ids.push(item.id.clone());
                to_persist.push(item.clone());
                count += 1;
            }
            if !cleared_stop_seed_ids.is_empty() {
                let mut coord = self.coord.lock();
                for id in &cleared_stop_seed_ids {
                    coord.set_stop_seed(id, false);
                }
            }
            if !to_persist.is_empty() {
                self.persist_downloads_batch(&to_persist);
            }
        }

        if count > 0 {
            self.schedule_queued_downloads();
            self.emit_downloads_updated(true);
            self.scheduler_notify.notify_one();
        }
        count
    }

    /// Pause all active, queued, and seeding downloads.
    pub fn pause_all(&self) -> usize {
        let ids: Vec<String> = {
            let map = self.downloads.read();
            map.values()
                .filter(|d| {
                    matches!(
                        d.status,
                        DownloadStatus::Queued
                            | DownloadStatus::Downloading
                            | DownloadStatus::Seeding
                    )
                })
                .map(|d| d.id.clone())
                .collect()
        };
        self.pause_downloads(&ids)
    }

    /// Remove a download item: cancels any active worker or extraction and awaits its exit,
    /// cancels only its Chromium browser-stream GUID (without disturbing sibling streams),
    /// deletes from DB with tombstone, removes `.aetherpart`, optionally deletes the target
    /// file & extracted folder, and cleans up any orphaned cached `torrent-file://`.
    pub async fn remove_download(&self, id: &str, delete_file: bool) -> bool {
        let removed_count = self
            .remove_downloads_internal(&[id.to_string()], delete_file)
            .await;
        removed_count > 0
    }

    /// Remove multiple download items in a single batched pass, cancelling active workers/streams
    /// cleanly, awaiting all exit barriers before touching files on disk, and emitting one
    /// `DownloadsUpdated` event. Returns the number of items removed.
    pub async fn remove_downloads(&self, ids: &[String], delete_files: bool) -> usize {
        self.remove_downloads_internal(ids, delete_files).await
    }

    async fn remove_downloads_internal(&self, ids: &[String], delete_file: bool) -> usize {
        if ids.is_empty() {
            return 0;
        }
        let mut unique_ids = Vec::with_capacity(ids.len());
        let mut seen = HashSet::with_capacity(ids.len());
        for raw in ids {
            if seen.insert(raw.as_str()) {
                unique_ids.push(raw.clone());
            }
        }

        // Pre-canonicalize distinct save_dir & extracted_dir paths OUTSIDE `downloads.write()`.
        let mut norm_dir_cache: HashMap<String, String> = HashMap::new();
        let mut canon_dir_cache: HashMap<String, String> = HashMap::new();
        {
            let distinct: (HashSet<String>, HashSet<String>) = {
                let map = self.downloads.read();
                let mut save_dirs = HashSet::new();
                let mut ext_dirs = HashSet::new();
                for d in map.values() {
                    save_dirs.insert(d.save_dir.clone());
                    let ext = d.extracted_dir.trim();
                    if !ext.is_empty() {
                        ext_dirs.insert(ext.to_string());
                    }
                }
                (save_dirs, ext_dirs)
            };
            let need_set_prune = !self.coord.lock().set_passwords.is_empty();
            for sd in distinct.0 {
                norm_dir_cache.insert(sd.clone(), normalized_save_dir_key(Path::new(&sd)));
                if need_set_prune {
                    canon_dir_cache.insert(
                        sd.clone(),
                        crate::archives_ctrl::canonical_dir_string(Path::new(&sd)),
                    );
                }
            }
            for ed in distinct.1 {
                if !norm_dir_cache.contains_key(&ed) {
                    norm_dir_cache.insert(ed.clone(), normalized_save_dir_key(Path::new(&ed)));
                }
            }
        }

        struct RemovedEntry {
            item: DownloadItem,
            other_owns_path: bool,
            other_owns_extracted: bool,
        }

        // 1. Remove from memory under `downloads.write()` FIRST (consistent lock ordering),
        //    check sibling path/extracted_dir ownership, record SQLite tombstones atomically,
        //    signal cancellation on all active workers/extractions, and collect per-GUID
        //    browser stream IDs to cancel.
        let (removed_entries, all_exits, cancelled_guids) = {
            let mut map = self.downloads.write();
            let mut raw_removed: Vec<DownloadItem> = Vec::with_capacity(unique_ids.len());
            let mut exits: Vec<ExitSignal> = Vec::new();
            let mut guids: Vec<String> = Vec::new();

            for id in &unique_ids {
                if let Some(item) = map.remove(id) {
                    raw_removed.push(item);
                }
                {
                    let mut coord = self.coord.lock();
                    exits.extend(coord.cancel_all_tasks_for(id));
                    coord.clear_download_metadata(id);
                    guids.extend(coord.detach_browser_stream_guids_for(id));
                }
                let pending_tx = self.preintercept_txs.lock().remove(id);
                if let Some(tx) = pending_tx {
                    let _ = tx.send(CapturePreInterceptVerdict::Rejected {
                        reason: "Download cancelled by user".into(),
                    });
                }
                self.persist_delete_download(id);
            }

            // Build ownership sets for remaining downloads using cached dir keys (0 syscalls).
            let mut remaining_paths: HashSet<(String, String)> = HashSet::new();
            let mut remaining_ext_dirs: HashSet<String> = HashSet::new();
            if !raw_removed.is_empty() {
                for other in map.values() {
                    let dk = normalized_save_dir_key_cached(&mut norm_dir_cache, &other.save_dir);
                    let nk = normalized_filename_key(&other.filename);
                    remaining_paths.insert((dk, nk));
                    let o_ext = other.extracted_dir.trim();
                    if !o_ext.is_empty() {
                        remaining_ext_dirs
                            .insert(normalized_save_dir_key_cached(&mut norm_dir_cache, o_ext));
                    }
                }
            }

            let mut entries = Vec::with_capacity(raw_removed.len());
            for item in raw_removed {
                let item_dir_key =
                    normalized_save_dir_key_cached(&mut norm_dir_cache, &item.save_dir);
                let item_name_key = normalized_filename_key(&item.filename);
                let owns_path = remaining_paths.contains(&(item_dir_key, item_name_key));
                let ext_trimmed = item.extracted_dir.trim();
                let owns_extracted = if ext_trimmed.is_empty() {
                    false
                } else {
                    let ext_key = normalized_save_dir_key_cached(&mut norm_dir_cache, ext_trimmed);
                    remaining_ext_dirs.contains(&ext_key)
                };
                entries.push(RemovedEntry {
                    item,
                    other_owns_path: owns_path,
                    other_owns_extracted: owns_extracted,
                });
            }

            self.prune_orphaned_set_passwords_locked_with_cache(&map, &mut canon_dir_cache);
            (entries, exits, guids)
        };

        // 2. Cancel each removed webkit download stream individually by Chromium GUID
        //    without disturbing sibling active browser streams!
        for guid in cancelled_guids {
            let _ = self.capture.cancel_download(&guid).await;
        }

        // 3. Await exit of all active workers & extractions BEFORE touching files on disk
        let mut timed_out_exits = Vec::new();
        if !all_exits.is_empty()
            && tokio::time::timeout(
                TASK_EXIT_WAIT_TIMEOUT,
                join_all(all_exits.iter().map(ExitSignal::wait)),
            )
            .await
            .is_err()
        {
            timed_out_exits = all_exits.into_iter().filter(|ex| !ex.is_done()).collect();
        }

        if removed_entries.is_empty() {
            self.emit_downloads_updated(true);
            return 0;
        }

        let removed_count = removed_entries.len();
        let mut deferred_cleanup_targets: Vec<(PathBuf, PathBuf, PathBuf, String)> = Vec::new();

        for mut entry in removed_entries {
            let item = &entry.item;
            let refresh_sibling_ownership =
                |other_owns_path: &mut bool, other_owns_extracted: &mut bool| {
                    let need_ext = !*other_owns_extracted && !item.extracted_dir.trim().is_empty();
                    if *other_owns_path && !need_ext {
                        return;
                    }
                    let map = self.downloads.read();
                    if !*other_owns_path {
                        let item_dir_key = normalized_save_dir_key(Path::new(&item.save_dir));
                        let item_name_key = normalized_filename_key(&item.filename);
                        *other_owns_path = map.values().any(|other| {
                            normalized_save_dir_key(Path::new(&other.save_dir)) == item_dir_key
                                && normalized_filename_key(&other.filename) == item_name_key
                        });
                    }
                    if need_ext {
                        let ext_key = normalized_save_dir_key(Path::new(item.extracted_dir.trim()));
                        *other_owns_extracted = map.values().any(|other| {
                            let o_ext = other.extracted_dir.trim();
                            !o_ext.is_empty()
                                && normalized_save_dir_key(Path::new(o_ext)) == ext_key
                        });
                    }
                };

            refresh_sibling_ownership(&mut entry.other_owns_path, &mut entry.other_owns_extracted);

            // Remove from BitTorrent backend if active
            if !item.torrent_gid.is_empty() {
                self.coord
                    .lock()
                    .torrent_gid_engines
                    .remove(&item.torrent_gid);
                let _ = self
                    .torrents
                    .remove(&item.torrent_gid, delete_file && !entry.other_owns_path)
                    .await;
                refresh_sibling_ownership(
                    &mut entry.other_owns_path,
                    &mut entry.other_owns_extracted,
                );
            }

            // Clean up `.aetherpart` and (when delete_file=true) target file & extracted_dir safely
            // without ever dereferencing leaf symlinks or NTFS junctions.
            let save_root = PathBuf::from(&item.save_dir);
            let safe_leaf = sanitize_filename(&item.filename);
            let target_path = save_root.join(&safe_leaf);
            let part_p = part_path(&target_path);

            if !timed_out_exits.is_empty() {
                deferred_cleanup_targets.push((
                    save_root.clone(),
                    target_path.clone(),
                    part_p.clone(),
                    item.extracted_dir.trim().to_string(),
                ));
            }

            if let Ok(canon_root) = fs::canonicalize(win_long_fs_path(&save_root)) {
                if !entry.other_owns_path {
                    safe_delete_contained_path(&part_p, &canon_root, false);
                }
                if delete_file {
                    if !entry.other_owns_path {
                        safe_delete_contained_path(&target_path, &canon_root, true);
                    }
                    if !entry.other_owns_extracted && !item.extracted_dir.trim().is_empty() {
                        let ext_p = PathBuf::from(item.extracted_dir.trim());
                        safe_delete_contained_path(&ext_p, &canon_root, true);
                    }
                }
            }

            self.cleanup_orphan_torrent_file(&item.resolved_url);
        }

        // If any worker exceeded TASK_EXIT_WAIT_TIMEOUT, perform a second containment-verified
        // cleanup pass once it finally exits so late writes cannot leave orphaned `.aetherpart`
        // or target files behind (re-checking sibling ownership so re-added downloads stay safe).
        if !timed_out_exits.is_empty()
            && !deferred_cleanup_targets.is_empty()
            && let Some(rt) = self.runtime_handle()
        {
            let downloads = Arc::clone(&self.downloads);
            rt.spawn(async move {
                join_all(timed_out_exits.iter().map(ExitSignal::wait)).await;
                let map = downloads.read();
                for (save_root, target_path, part_p, ext_str) in deferred_cleanup_targets {
                    let dir_key = normalized_save_dir_key(&save_root);
                    let leaf_name = target_path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let name_key = normalized_filename_key(&leaf_name);
                    let sibling_owns_path = map.values().any(|other| {
                        normalized_save_dir_key(Path::new(&other.save_dir)) == dir_key
                            && normalized_filename_key(&other.filename) == name_key
                    });
                    let sibling_owns_ext = !ext_str.is_empty() && {
                        let ext_key = normalized_save_dir_key(Path::new(&ext_str));
                        map.values().any(|other| {
                            let o_ext = other.extracted_dir.trim();
                            !o_ext.is_empty()
                                && normalized_save_dir_key(Path::new(o_ext)) == ext_key
                        })
                    };
                    if let Ok(canon_root) = fs::canonicalize(win_long_fs_path(&save_root)) {
                        if !sibling_owns_path {
                            safe_delete_contained_path(&part_p, &canon_root, false);
                        }
                        if delete_file {
                            if !sibling_owns_path {
                                safe_delete_contained_path(&target_path, &canon_root, true);
                            }
                            if !sibling_owns_ext && !ext_str.is_empty() {
                                safe_delete_contained_path(Path::new(&ext_str), &canon_root, true);
                            }
                        }
                    }
                }
            });
        }

        self.refresh_sleep_inhibitor();
        self.emit_downloads_updated(true);
        self.scheduler_notify.notify_one();
        removed_count
    }

    /// Prune any `set_passwords` entries whose multi-part archive set no longer has any
    /// remaining download items in `downloads`. Caller must hold `self.downloads` lock.
    #[allow(dead_code)]
    pub(crate) fn prune_orphaned_set_passwords_locked(
        &self,
        downloads: &HashMap<String, DownloadItem>,
    ) {
        let mut dir_cache = HashMap::new();
        self.prune_orphaned_set_passwords_locked_with_cache(downloads, &mut dir_cache);
    }

    /// Cached variant of [`Self::prune_orphaned_set_passwords_locked`] that avoids repeated
    /// `fs::canonicalize()` syscalls under `downloads.write()` by consulting `dir_cache`
    /// (pre-populated outside `downloads.write()` by callers).
    pub(crate) fn prune_orphaned_set_passwords_locked_with_cache(
        &self,
        downloads: &HashMap<String, DownloadItem>,
        dir_cache: &mut HashMap<String, String>,
    ) {
        let mut coord = self.coord.lock();
        let sp = &mut coord.set_passwords;
        if sp.is_empty() {
            return;
        }
        if downloads.is_empty() {
            sp.clear();
            return;
        }
        let mut dirs_to_names: HashMap<String, (PathBuf, HashSet<String>)> = HashMap::new();
        let mut item_canons: Vec<(&DownloadItem, String)> = Vec::with_capacity(downloads.len());
        for d in downloads.values() {
            let canon = crate::archives_ctrl::canonical_dir_string_cached(dir_cache, &d.save_dir);
            dirs_to_names
                .entry(canon.clone())
                .or_insert_with(|| (PathBuf::from(&d.save_dir), HashSet::new()))
                .1
                .insert(d.filename.clone());
            item_canons.push((d, canon));
        }
        let mut live_keys = HashSet::new();
        for (d, canon) in item_canons {
            if let Some((parent, sibs)) = dirs_to_names.get(&canon)
                && let Some((bk, _)) =
                    crate::archives_ctrl::split_set_info_for_name(&d.filename, parent, sibs)
            {
                live_keys.insert(format!("{canon}::{bk}"));
            }
        }
        sp.retain(|k, _| live_keys.contains(k));
    }

    pub(crate) fn cleanup_orphan_torrent_file(&self, resolved_url: &str) {
        let Some(raw_path) = resolved_url.strip_prefix("torrent-file://") else {
            return;
        };
        let still_referenced = {
            let dls = self.downloads.read();
            let in_dl = dls.values().any(|d| d.resolved_url == resolved_url);
            if in_dl {
                true
            } else {
                self.grabbed
                    .read()
                    .iter()
                    .any(|g| g.resolved_url == resolved_url)
            }
        };
        if still_referenced {
            return;
        }
        let cand = resolve_local_torrent_path(raw_path);
        let store_dir = torrents_store_dir();
        if let Ok(canon_store) = fs::canonicalize(win_long_fs_path(&store_dir)) {
            safe_delete_contained_path(&cand, &canon_store, false);
        }
    }

    /// Clear all `Completed` entries from memory & SQLite (with tombstones, full auxiliary map
    /// cleanup, consistent lock ordering, and orphan torrent cleanup).
    pub fn clear_completed(&self) -> Result<usize> {
        let mut dir_cache: HashMap<String, String> = HashMap::new();
        if !self.coord.lock().set_passwords.is_empty() {
            let distinct: HashSet<String> = {
                let map = self.downloads.read();
                map.values().map(|d| d.save_dir.clone()).collect()
            };
            for sd in distinct {
                dir_cache.insert(
                    sd.clone(),
                    crate::archives_ctrl::canonical_dir_string(Path::new(&sd)),
                );
            }
        }

        let mut removed_resolved = Vec::new();
        let cleared_count = {
            // Acquire `downloads.write()` FIRST for consistent lock ordering with DB & aux maps.
            let mut map = self.downloads.write();
            let db_ids = self.db.clear_completed()?;
            let mut all_ids: HashSet<String> = db_ids.into_iter().collect();

            let mem_completed: Vec<String> = map
                .values()
                .filter(|d| d.status == DownloadStatus::Completed)
                .map(|d| d.id.clone())
                .collect();
            for id in mem_completed {
                if all_ids.insert(id.clone()) {
                    self.persist_delete_download(&id);
                }
            }

            for id in &all_ids {
                if let Some(it) = map.remove(id) {
                    removed_resolved.push(it.resolved_url);
                }
                {
                    let mut coord = self.coord.lock();
                    let _ = coord.cancel_all_tasks_for(id);
                    coord.clear_download_metadata(id);
                    let _ = coord.detach_browser_stream_guids_for(id);
                }
                self.preintercept_txs.lock().remove(id);
            }
            self.prune_orphaned_set_passwords_locked_with_cache(&map, &mut dir_cache);
            all_ids.len()
        };

        for res_u in removed_resolved {
            self.cleanup_orphan_torrent_file(&res_u);
        }
        self.emit_downloads_updated(true);
        Ok(cleared_count)
    }

    /// Reset a download item cleanly and re-queue it from byte 0.
    pub async fn redownload_item(self: &Arc<Self>, id: &str) -> bool {
        self.redownload_item_with_timeout(id, TASK_EXIT_WAIT_TIMEOUT)
            .await
    }

    async fn redownload_item_with_timeout(
        self: &Arc<Self>,
        id: &str,
        wait_timeout: Duration,
    ) -> bool {
        const MAX_SETTLE_ROUNDS: usize = 4;

        let mut ready = false;
        for round in 0..=MAX_SETTLE_ROUNDS {
            if self.shutting_down.load(Ordering::Acquire) {
                return false;
            }
            let mut dir_cache: HashMap<String, String> = {
                let distinct: HashSet<String> = {
                    let map = self.downloads.read();
                    map.values().map(|d| d.save_dir.clone()).collect()
                };
                let mut c = HashMap::with_capacity(distinct.len());
                for sd in distinct {
                    c.insert(sd.clone(), normalized_save_dir_key(Path::new(&sd)));
                }
                c
            };
            let pending_cleanup: Option<(Vec<ExitSignal>, String, Vec<String>)> = {
                let mut map = self.downloads.write();
                if !map.contains_key(id) {
                    return false;
                }
                let (exits, cancelled_guids) = {
                    let mut coord = self.coord.lock();
                    let exits = coord.cancel_all_tasks_for(id);
                    coord.set_stop_seed(id, false);
                    coord.set_downloaded_ready(id, false);
                    let guids = coord.detach_browser_stream_guids_for(id);
                    (exits, guids)
                };
                let pending_tx = self.preintercept_txs.lock().remove(id);
                if let Some(tx) = pending_tx {
                    let _ = tx.send(CapturePreInterceptVerdict::Rejected {
                        reason: "Download restarted by user".into(),
                    });
                }

                let old_gid = map
                    .get_mut(id)
                    .map(|item| std::mem::take(&mut item.torrent_gid))
                    .unwrap_or_default();

                if !exits.is_empty() || !old_gid.is_empty() || !cancelled_guids.is_empty() {
                    // Park the item in `Paused` (with cleared quota timer and torrent GID) and
                    // persist while still holding `downloads.write()` so neither the scheduler,
                    // quota auto-resume, nor an early abort/crash can leave stale active state.
                    if let Some(item) = map.get_mut(id) {
                        item.status = DownloadStatus::Paused;
                        item.speed_bps = 0.0;
                        item.upload_bps = 0.0;
                        item.eta_seconds = 0;
                        item.quota_reset_at = 0.0;
                        self.persist_download(item, false);
                    }
                    Some((exits, old_gid, cancelled_guids))
                } else {
                    // We hold `downloads.write()` with `id` present, zero active tasks, and no
                    // pending `torrent_gid`. Check sibling path ownership and unlink `.aetherpart`
                    // BEFORE transitioning to `Queued` so no newly started worker can race with it.
                    let item_snap = map.get(id).expect("checked contains_key above");
                    let item_dir_key =
                        normalized_save_dir_key_cached(&mut dir_cache, &item_snap.save_dir);
                    let item_name_key = normalized_filename_key(&item_snap.filename);
                    let other_owns_path = map.values().any(|other| {
                        other.id != id
                            && normalized_save_dir_key_cached(&mut dir_cache, &other.save_dir)
                                == item_dir_key
                            && normalized_filename_key(&other.filename) == item_name_key
                    });
                    let save_root = PathBuf::from(&item_snap.save_dir);
                    let target = save_root.join(sanitize_filename(&item_snap.filename));
                    let old_part = part_path(&target);
                    if !other_owns_path
                        && let Ok(canon_root) = fs::canonicalize(win_long_fs_path(&save_root))
                    {
                        safe_delete_contained_path(&old_part, &canon_root, false);
                    }

                    let item = map.get_mut(id).expect("checked contains_key above");
                    item.status = DownloadStatus::Queued;
                    item.downloaded_bytes = 0;
                    item.speed_bps = 0.0;
                    item.upload_bps = 0.0;
                    item.eta_seconds = 0;
                    item.chunks.clear();
                    item.error.clear();
                    item.etag.clear();
                    item.last_modified.clear();
                    item.quota_reset_at = 0.0;
                    item.completed_at = None;
                    item.sha256.clear();
                    item.extracted_dir.clear();
                    item.uploaded_bytes = 0;
                    item.seeding_elapsed_secs = 0.0;
                    item.share_ratio = 0.0;
                    if item.quality_label != "Captured"
                        && !item.engine.eq_ignore_ascii_case("webkit")
                        && !item.resolved_url.starts_with("torrent-")
                        && !item.resolved_url.starts_with("mega-node://")
                        && aether_resolvers::is_file_host(&item.url)
                    {
                        item.resolved_url.clear();
                    }

                    // Persist while still holding `downloads.write()` with `allow_resurrect = false`
                    // so a concurrently tombstoned row can never be resurrected and a newly launched
                    // worker's DB state can never be rolled back.
                    self.persist_download(item, false);
                    None
                }
            };

            let Some((exits, old_gid, cancelled_guids)) = pending_cleanup else {
                ready = true;
                break;
            };

            // Cancel ONLY this download's browser-stream GUID(s), wait for any active
            // worker/extraction to exit, and remove old torrent GID outside lock.
            for guid in cancelled_guids {
                let _ = self.capture.cancel_download(&guid).await;
            }
            let timed_out = if !exits.is_empty() {
                tokio::time::timeout(wait_timeout, join_all(exits.iter().map(ExitSignal::wait)))
                    .await
                    .is_err()
            } else {
                false
            };
            if !old_gid.is_empty() {
                self.coord.lock().torrent_gid_engines.remove(&old_gid);
                let _ = self.torrents.remove(&old_gid, false).await;
            }

            if timed_out || !exits.iter().all(ExitSignal::is_done) || round == MAX_SETTLE_ROUNDS {
                self.emit_downloads_updated(true);
                return false;
            }
        }
        if !ready {
            return false;
        }

        self.schedule_queued_downloads();
        self.emit_downloads_updated(true);
        self.scheduler_notify.notify_one();
        true
    }

    /// Compute and persist lowercase hex SHA-256 for a completed download file.
    pub async fn compute_sha256(&self, id: &str) -> Result<String> {
        self.compute_sha256_with(id, |tp| compute_file_sha256(&tp))
            .await
    }

    async fn compute_sha256_with<F>(&self, id: &str, hash_fn: F) -> Result<String>
    where
        F: FnOnce(PathBuf) -> std::io::Result<String> + Send + 'static,
    {
        let (orig_completed_at, orig_save_dir, orig_filename, target_path) = {
            let map = self.downloads.read();
            let item = map
                .get(id)
                .ok_or_else(|| anyhow!("Download not found: {id}"))?;
            if item.status != DownloadStatus::Completed {
                return Err(anyhow!(
                    "Cannot compute SHA-256 while download is not completed"
                ));
            }
            let target_path = PathBuf::from(&item.save_dir).join(sanitize_filename(&item.filename));
            (
                item.completed_at,
                item.save_dir.clone(),
                item.filename.clone(),
                target_path,
            )
        };
        if !win_long_fs_path(&target_path).is_file() {
            return Err(anyhow!(
                "Downloaded file not found on disk: {}",
                target_path.display()
            ));
        }

        let tp = target_path.clone();
        let digest = tokio::task::spawn_blocking(move || hash_fn(tp))
            .await
            .map_err(|e| anyhow!("SHA-256 task failed: {e}"))??;

        {
            let mut map = self.downloads.write();
            let Some(item) = map.get_mut(id) else {
                return Err(anyhow!("Download changed while computing SHA-256"));
            };
            if item.status != DownloadStatus::Completed
                || item.completed_at != orig_completed_at
                || item.save_dir != orig_save_dir
                || item.filename != orig_filename
            {
                return Err(anyhow!("Download changed while computing SHA-256"));
            }
            item.sha256 = digest.clone();
            self.persist_download(item, false);
        }
        self.emit_downloads_updated(true);
        Ok(digest)
    }

    // ── Settings, Proxies, Quotas, Debrid, Cookies, Engines & Updates ──────

    /// Return a cloned copy of the current [`AppSettings`].
    pub fn get_settings(&self) -> AppSettings {
        self.settings.read().clone()
    }

    /// Atomically mutate settings via `patch_fn`, sanitize, persist to SQLite (serialized by
    /// `settings_persist_lock` without holding `settings.write()` across disk I/O), update
    /// `TokenBucketLimiter`, batch-propagate `auto_extract` to unfinished items, invalidate
    /// Debrid/browser-cookie caches when config changes, refresh `disk_usage` when
    /// `download_dir` changes, and wake the scheduler.
    pub fn update_settings<F>(self: &Arc<Self>, patch_fn: F) -> Result<AppSettings>
    where
        F: FnOnce(&mut AppSettings),
    {
        let (old_s, new_s) = {
            let _persist_guard = self.settings_persist_lock.lock();
            let (prev, next) = {
                let mut guard = self.settings.write();
                let prev = guard.clone();
                patch_fn(&mut guard);
                guard.sanitize();
                (prev, guard.clone())
            };
            if let Err(err) = self.persist_settings(&next) {
                *self.settings.write() = prev;
                return Err(err);
            }
            (prev, next)
        };

        // Live global bandwidth limiter update
        if old_s.speed_limit_kbps != new_s.speed_limit_kbps {
            self.limiter.set_limit_kbps(new_s.speed_limit_kbps);
        }
        // Propagate torrent speed caps, peer cap, sequential mode, and DHT/PEX asynchronously if changed
        if !self.shutting_down.load(Ordering::Acquire)
            && (old_s.speed_limit_kbps != new_s.speed_limit_kbps
                || old_s.torrent_upload_limit_kbps != new_s.torrent_upload_limit_kbps
                || old_s.torrent_max_peers != new_s.torrent_max_peers
                || old_s.torrent_sequential != new_s.torrent_sequential
                || old_s.torrent_enable_dht != new_s.torrent_enable_dht)
        {
            if let Some(rt) = self.runtime_handle() {
                let torrents = Arc::clone(&self.torrents);
                let sync_lock = Arc::clone(&self.torrent_sync_lock);
                let dht_changed = old_s.torrent_enable_dht != new_s.torrent_enable_dht;
                let eng_sync = Arc::clone(self);
                rt.spawn(async move {
                    // Serialize live propagation and re-read the latest committed `AppSettings`
                    // under `sync_lock` so rapid keystroke edits never settle on stale caps/DHT.
                    let _guard = sync_lock.lock().await;
                    let latest = eng_sync.settings.read().clone();
                    torrents
                        .update_limits(
                            latest.speed_limit_kbps,
                            latest.torrent_upload_limit_kbps,
                            Some(latest.torrent_max_peers),
                            Some(latest.torrent_sequential),
                        )
                        .await;
                    if dht_changed
                        && let Err(err) = torrents.sync_dht(latest.torrent_enable_dht).await
                    {
                        warn!("Live torrent DHT/PEX sync failed: {err}");
                        eng_sync.emit(EngineEvent::Toast {
                            kind: "warning".into(),
                            title: "BitTorrent DHT/PEX".into(),
                            message: err,
                            persistent: false,
                            action_hint: String::new(),
                        });
                    }
                });
            } else {
                warn!(
                    "update_settings could not propagate torrent limits: no Tokio runtime handle attached"
                );
            }
        }

        // Batch-propagate `auto_extract` to unfinished items without holding `downloads.write()`
        // across SQLite writes (persisting each changed row under `downloads.read()` preserves
        // strict `downloads -> db` serialization with writers while letting UI reads proceed).
        if old_s.auto_extract != new_s.auto_extract {
            let changed_ids: Vec<String> = {
                let mut map = self.downloads.write();
                let mut ids = Vec::new();
                for item in map.values_mut() {
                    if !matches!(
                        item.status,
                        DownloadStatus::Completed | DownloadStatus::Extracting
                    ) && item.auto_extract != new_s.auto_extract
                    {
                        item.auto_extract = new_s.auto_extract;
                        ids.push(item.id.clone());
                    }
                }
                ids
            };
            if !changed_ids.is_empty() {
                let map = self.downloads.read();
                let to_persist: Vec<DownloadItem> = changed_ids
                    .iter()
                    .filter_map(|id| map.get(id).cloned())
                    .collect();
                self.persist_downloads_batch(&to_persist);
            }
        }

        // Invalidate browser cookie extraction cache immediately when cookie source changes
        if old_s.cookies_browser != new_s.cookies_browser
            || old_s.cookies_file != new_s.cookies_file
        {
            clear_browser_cookie_cache();
        }

        // Invalidate & immediately refresh async disk-usage cache when `download_dir` changes
        if old_s.download_dir != new_s.download_dir {
            *self.disk_usage_cache.lock() = None;
            self.trigger_disk_usage_refresh(&new_s.download_dir);
        }

        // Invalidate Debrid provider domain cache if Debrid or proxy routing changed
        if old_s.debrid_provider != new_s.debrid_provider
            || old_s.debrid_api_key != new_s.debrid_api_key
            || old_s.proxy_mode != new_s.proxy_mode
            || old_s.proxy_bypass_debrid != new_s.proxy_bypass_debrid
        {
            invalidate_domain_cache();
        }

        if old_s.proxy_mode != new_s.proxy_mode
            || old_s.dual_stack_failover != new_s.dual_stack_failover
            || old_s.auto_discover_local_proxies != new_s.auto_discover_local_proxies
        {
            self.emit_proxies_updated();
        }

        self.reconcile_quota_auto_resume();
        self.schedule_queued_downloads();
        self.emit_downloads_updated(true);
        self.scheduler_notify.notify_one();
        Ok(new_s)
    }

    /// Persist window position/size/maximized geometry quietly without broadcasting
    /// full `DownloadsUpdated` snapshots or waking the download scheduler.
    pub fn save_window_geometry(
        &self,
        x: i32,
        y: i32,
        width: u32,
        height: u32,
        maximized: bool,
    ) -> Result<()> {
        let _persist_guard = self.settings_persist_lock.lock();
        let (prev, next, changed) = {
            let mut guard = self.settings.write();
            let prev = guard.clone();
            guard.window_x = x;
            guard.window_y = y;
            guard.window_width = width;
            guard.window_height = height;
            guard.window_maximized = maximized;
            guard.sanitize();
            let changed = prev.window_x != guard.window_x
                || prev.window_y != guard.window_y
                || prev.window_width != guard.window_width
                || prev.window_height != guard.window_height
                || prev.window_maximized != guard.window_maximized;
            (prev, guard.clone(), changed)
        };
        if !changed {
            return Ok(());
        }
        if let Err(err) = self.persist_settings(&next) {
            *self.settings.write() = prev;
            return Err(err);
        }
        Ok(())
    }

    pub fn add_proxies_from_text(self: &Arc<Self>, text: &str) -> Result<Vec<ProxyEntry>> {
        let added = self.proxies.add_proxies_from_text(text)?;
        if !added.is_empty() {
            self.emit_proxies_updated();
            self.reconcile_quota_auto_resume();
            self.schedule_queued_downloads();
            self.scheduler_notify.notify_one();
        }
        Ok(added)
    }

    pub fn add_proxy_preset(self: &Arc<Self>, preset_id: &str) -> Result<Option<ProxyEntry>> {
        let added = self.proxies.add_preset(preset_id)?;
        if added.is_some() {
            self.emit_proxies_updated();
            self.reconcile_quota_auto_resume();
            self.schedule_queued_downloads();
            self.scheduler_notify.notify_one();
        }
        Ok(added)
    }

    pub fn toggle_proxy(self: &Arc<Self>, id: &str, enabled: bool) -> Result<()> {
        self.proxies.toggle_proxy(id, enabled)?;
        if !enabled {
            clear_http_client_pool();
        }
        self.emit_proxies_updated();
        self.reconcile_quota_auto_resume();
        self.schedule_queued_downloads();
        self.scheduler_notify.notify_one();
        Ok(())
    }

    pub fn remove_proxy(self: &Arc<Self>, id: &str) -> Result<()> {
        self.proxies.remove_proxy(id)?;
        clear_http_client_pool();
        self.quotas.clear_route_cooldowns(id);
        self.emit_proxies_updated();
        self.reconcile_quota_auto_resume();
        self.emit_downloads_updated(true);
        Ok(())
    }

    pub fn clear_all_proxies(self: &Arc<Self>) -> Result<()> {
        let mut route_ids_to_clear: HashSet<String> = self
            .proxies
            .list_entries()
            .into_iter()
            .map(|p| p.id)
            .collect();
        // Also clear any proxy route cooldowns still present in QuotaTracker (incl. rotating circuits)
        let qsnap = self.quotas.get_snapshot();
        for host in qsnap.hosts {
            for rc in host.route_cooldowns {
                if !DUAL_STACK_DIRECT_IDS.contains(&rc.route_id.as_str()) {
                    route_ids_to_clear.insert(base_proxy_id(&rc.route_id).to_string());
                    route_ids_to_clear.insert(rc.route_id);
                }
            }
        }
        self.proxies.clear_all()?;
        clear_http_client_pool();
        for rid in route_ids_to_clear {
            if !rid.is_empty() && !DUAL_STACK_DIRECT_IDS.contains(&rid.as_str()) {
                self.quotas.clear_route_cooldowns(&rid);
            }
        }
        self.reconcile_quota_auto_resume();
        self.schedule_queued_downloads();
        self.emit_proxies_updated();
        self.emit_downloads_updated(true);
        self.scheduler_notify.notify_one();
        Ok(())
    }

    pub async fn scan_local_proxies(self: &Arc<Self>) -> Vec<ProxyEntry> {
        let found = self.proxies.discover_local_proxies().await;
        self.emit_proxies_updated();
        if !found.is_empty() {
            self.reconcile_quota_auto_resume();
            self.schedule_queued_downloads();
            self.scheduler_notify.notify_one();
        }
        found
    }

    /// Measure real HTTP exit IP and latency for a configured proxy via `wreq`.
    pub async fn test_single_proxy(&self, id: &str) -> ProxyTestResult {
        self.test_single_proxy_with_probe(id, None).await
    }

    /// Variant of [`Self::test_single_proxy`] accepting an optional IP echo probe URL override.
    pub async fn test_single_proxy_with_probe(
        &self,
        id: &str,
        probe_url_override: Option<&str>,
    ) -> ProxyTestResult {
        let entry = self.proxies.list_entries().into_iter().find(|p| p.id == id);
        let Some(entry) = entry else {
            return ProxyTestResult {
                id: id.to_string(),
                ok: false,
                ip: String::new(),
                latency_ms: None,
                error: "Proxy not found".into(),
            };
        };

        let session_tok = if entry.is_rotating() {
            Some(new_short_id())
        } else {
            None
        };
        let (proxy_url, _, pass) = build_entry_proxy_url(&entry, session_tok.as_deref());

        let cfg = HttpClientConfig {
            proxy_url: Some(proxy_url),
            local_address: None,
            connect_timeout: Duration::from_secs(8),
            read_timeout: Some(Duration::from_secs(10)),
            timeout: Some(Duration::from_secs(12)),
            chrome_tls: false,
            identity_encoding: false,
            pool_max_idle_per_host: 2,
            trust_env_proxy: false,
            force_http1: false,
            user_agent: None,
        };

        let client = match build_http_client(&cfg) {
            Ok(c) => c,
            Err(e) => {
                let err_msg = self.redact_error(&e.to_string(), Some(&pass));
                self.proxies
                    .update_health(id, None, None, Some(err_msg.clone()));
                self.emit_proxies_updated();
                return ProxyTestResult {
                    id: id.to_string(),
                    ok: false,
                    ip: String::new(),
                    latency_ms: None,
                    error: err_msg,
                };
            }
        };

        let targets: Vec<&str> = match probe_url_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => vec![u],
            None => PROXY_TEST_IP_PROBES.to_vec(),
        };

        let mut last_err = String::new();
        for target in targets {
            let started = Instant::now();
            let mut hdrs = HashMap::new();
            hdrs.insert("Accept".into(), "application/json, text/plain;q=0.9".into());
            match send_with_redirects(
                &client,
                Method::GET,
                target,
                &hdrs,
                false,
                cfg.proxy_url.as_deref(),
                None,
            )
            .await
            {
                Ok(rr) => {
                    let status = rr.response.status().as_u16();
                    if status >= 400 {
                        last_err = format!("Proxy probe returned HTTP {status}");
                        continue;
                    }
                    let body = rr.response.text().await.unwrap_or_default();
                    if let Some(ip) = parse_strict_ip_response(&body) {
                        let lat = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                        self.proxies
                            .update_health(id, Some(ip.clone()), Some(lat), None);
                        self.emit_proxies_updated();
                        return ProxyTestResult {
                            id: id.to_string(),
                            ok: true,
                            ip,
                            latency_ms: Some(lat),
                            error: String::new(),
                        };
                    }
                    last_err = "Proxy probe did not return a valid IP address".into();
                }
                Err(e) => {
                    last_err = self.redact_error(&e.to_string(), Some(&pass));
                }
            }
        }

        if last_err.is_empty() {
            last_err = "Proxy unreachable".into();
        }
        self.proxies
            .update_health(id, None, None, Some(last_err.clone()));
        self.emit_proxies_updated();
        ProxyTestResult {
            id: id.to_string(),
            ok: false,
            ip: String::new(),
            latency_ms: None,
            error: last_err,
        }
    }

    /// Concurrently test all configured proxies (bounded to 6 parallel probes).
    pub async fn test_all_proxies(self: &Arc<Self>) -> Vec<ProxyTestResult> {
        let ids: Vec<String> = self
            .proxies
            .list_entries()
            .into_iter()
            .map(|p| p.id)
            .collect();
        let results: Vec<ProxyTestResult> = stream::iter(ids)
            .map(|pid| {
                let eng = Arc::clone(self);
                async move { eng.test_single_proxy(&pid).await }
            })
            .buffer_unordered(6)
            .collect()
            .await;
        self.emit_proxies_updated();
        results
    }

    pub fn reset_host_quota(&self, host_key: &str) {
        self.quotas.reset_usage(host_key);
        self.emit_downloads_updated(true);
    }

    pub fn clear_host_cooldown(self: &Arc<Self>, host_key: &str, route_id: Option<&str>) {
        self.quotas.clear_cooldown(host_key, route_id);
        self.reconcile_quota_auto_resume();
        self.schedule_queued_downloads();
        self.emit_downloads_updated(true);
        self.scheduler_notify.notify_one();
    }

    pub async fn test_debrid(&self) -> DebridAccountStatus {
        let settings = self.settings.read().clone();
        let proxy_url = if settings.proxy_bypass_debrid {
            None
        } else {
            match self.proxies.pick_route(
                &settings,
                &self.quotas,
                "https://api.real-debrid.com/",
                "",
                "",
                &HashSet::new(),
                None,
            ) {
                Ok(route) => route.proxy_url,
                Err(e) => {
                    return DebridAccountStatus {
                        ok: false,
                        username: String::new(),
                        message: self.redact_error(&e.to_string(), None),
                    };
                }
            }
        };
        let mut res = test_debrid_account(
            &settings.debrid_provider,
            &settings.debrid_api_key,
            proxy_url.as_deref(),
        )
        .await;
        if !res.message.is_empty() {
            res.message = self.redact_error(&res.message, None);
        }
        res
    }

    pub async fn test_cookies(&self) -> CookieTestResult {
        let (browser, file_path) = {
            let s = self.settings.read();
            (s.cookies_browser.clone(), s.cookies_file.clone())
        };
        if browser.is_empty() || browser == "none" {
            return CookieTestResult {
                ok: false,
                browser,
                count: 0,
                message: "No cookie source selected.".into(),
            };
        }
        let b_clone = browser.clone();
        let f_opt = if file_path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(file_path.trim()))
        };
        match tokio::task::spawn_blocking(move || {
            load_browser_cookies(&b_clone, f_opt.as_deref(), None)
        })
        .await
        {
            Ok(Ok(cookies)) => {
                let count = cookies.len();
                CookieTestResult {
                    ok: count > 0,
                    browser: browser.clone(),
                    count,
                    message: if count > 0 {
                        format!("Loaded {count} cookies from {browser}.")
                    } else {
                        format!("No readable cookies found in {browser}.")
                    },
                }
            }
            Ok(Err(e)) => CookieTestResult {
                ok: false,
                browser,
                count: 0,
                message: e.to_string(),
            },
            Err(e) => CookieTestResult {
                ok: false,
                browser,
                count: 0,
                message: format!("Cookie test failed: {e}"),
            },
        }
    }

    pub fn detect_cookie_browsers(&self) -> Vec<CookieBrowserInfo> {
        capture_detect_cookie_browsers()
    }

    pub fn detect_capture_browsers(&self) -> CaptureBrowserDetection {
        let pref = self.settings.read().capture_browser.clone();
        capture_detect_browsers(&pref)
    }

    pub fn get_engines(&self) -> Vec<EngineStatusRow> {
        let (_, mut tool_engines) = detect_local_tools();
        let torrent_engines = detect_torrent_engines();
        for te in torrent_engines {
            if !tool_engines.iter().any(|e| e.id == te.id) {
                tool_engines.push(te);
            }
        }
        tool_engines
    }

    pub async fn check_updates(&self) -> UpdateCheckReport {
        self.check_updates_with_url(None).await
    }

    pub async fn check_updates_with_url(
        &self,
        api_url_override: Option<&str>,
    ) -> UpdateCheckReport {
        let settings = self.settings.read().clone();
        check_for_updates(&settings, &self.proxies, &self.quotas, api_url_override).await
    }

    /// Self-update the installed `yt-dlp` binary via `yt-dlp -U`, strictly respecting
    /// `proxy_mode` / `always_proxy` route selection and shutdown cancellation.
    pub async fn run_ytdlp_update(&self) -> Result<String, String> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err("Application is shutting down".into());
        }
        let settings = self.settings.read().clone();
        let route = self
            .proxies
            .pick_route(
                &settings,
                &self.quotas,
                YTDLP_LATEST_RELEASE_API,
                "",
                "",
                &HashSet::new(),
                None,
            )
            .map_err(|e| self.redact_error(&e.to_string(), None))?;
        net_update_ytdlp(&route, &self.shutting_down)
            .await
            .map_err(|e| self.redact_error(&e.to_string(), Some(&route.password)))
    }

    /// Download and SHA-256 verify the platform-appropriate AetherDL installer for `release_tag`
    /// into a private per-user updates cache directory, strictly respecting `proxy_mode` /
    /// `always_proxy` route selection.
    pub async fn download_and_verify_app_update(
        &self,
        release_tag: &str,
        on_progress: Option<UpdateProgressCallback>,
    ) -> Result<PathBuf, String> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err("Application is shutting down".into());
        }
        let settings = self.settings.read().clone();
        let route = self
            .proxies
            .pick_route(
                &settings,
                &self.quotas,
                GITHUB_LATEST_RELEASE_API,
                "",
                "",
                &HashSet::new(),
                None,
            )
            .map_err(|e| self.redact_error(&e.to_string(), None))?;
        let dest_dir = app_cache_dir().join("updates");
        fs::create_dir_all(win_long_fs_path(&dest_dir))
            .map_err(|e| format!("Failed creating updates directory: {e}"))?;
        enforce_private_permissions(&dest_dir, true);

        let trust_env_proxy = route.proxy_url.is_none() && settings.proxy_mode == "off";
        net_download_app_update(
            release_tag,
            &route,
            trust_env_proxy,
            &dest_dir,
            &self.shutting_down,
            on_progress,
        )
        .await
        .map_err(|e| self.redact_error(&e.to_string(), Some(&route.password)))
    }

    /// Launch a previously SHA-256 verified AetherDL installer detached from the current process.
    /// Rejects missing files, symlinks, non-regular files, and unexpected installer extensions.
    pub fn launch_verified_updater(path: &Path) -> Result<(), String> {
        if path.as_os_str().is_empty() {
            return Err("Updater path cannot be empty".into());
        }
        let long_p = win_long_fs_path(path);
        let meta = fs::symlink_metadata(&long_p)
            .map_err(|e| format!("Verified updater file not found: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("Refusing to launch symlinked updater path".into());
        }
        if !meta.is_file() {
            return Err("Updater path is not a regular file".into());
        }
        let canon = fs::canonicalize(&long_p)
            .map_err(|e| format!("Failed canonicalizing updater path: {e}"))?;
        let clean = strip_win_long_prefix(&canon);
        let ext_low = clean
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();

        #[cfg(windows)]
        {
            if ext_low != "exe" {
                return Err("Windows updater must be a verified .exe installer".into());
            }
            let mut cmd = Command::new(&clean);
            cmd.arg("/AETHER_SELFUPDATE")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            match cmd.spawn() {
                Ok(_) => Ok(()),
                Err(_) if open_path(&clean) => Ok(()),
                Err(e) => Err(format!("Failed launching verified installer: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            if ext_low != "run" {
                return Err("Linux updater must be a verified .run installer".into());
            }
            if !is_executable_file(&clean) {
                return Err("Verified updater file is not executable".into());
            }
            use std::os::unix::process::CommandExt;
            let mut cmd = Command::new(&clean);
            cmd.arg("--restart")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0);
            spawn_command_retry_busy(&mut cmd)
                .map(|_| ())
                .map_err(|e| format!("Failed launching verified installer: {e}"))
        }
    }

    pub(crate) fn build_reconnect_hooks(self: &Arc<Self>) -> ReconnectHooks {
        let eng_list = Arc::clone(self);
        let eng_pause = Arc::clone(self);
        let eng_running = Arc::clone(self);
        let eng_resume = Arc::clone(self);
        let eng_always_proxy = Arc::clone(self);

        ReconnectHooks {
            list_active_transfers: Arc::new(move |trigger_id, waiters| {
                let mut non_res = Vec::new();
                let mut res = Vec::new();
                let map = eng_list.downloads.read();
                for d in map.values() {
                    if d.id == trigger_id || waiters.contains(&d.id) {
                        continue;
                    }
                    match d.status {
                        DownloadStatus::Extracting => non_res.push(d.id.clone()),
                        DownloadStatus::Downloading => {
                            if d.supports_range || d.engine == "torrent" || d.engine == "mega" {
                                res.push(d.id.clone());
                            } else {
                                non_res.push(d.id.clone());
                            }
                        }
                        _ => {}
                    }
                }
                (non_res, res)
            }),
            pause_transfer: Arc::new(move |id| {
                eng_pause.pause_download(id);
            }),
            is_transfer_running: Arc::new(move |id| {
                eng_running.coord.lock().is_transfer_running(id)
            }),
            resume_transfers: Arc::new(move |ids| {
                for id in ids {
                    eng_resume.resume_download(id);
                }
            }),
            is_always_proxy: Some(Arc::new(move || {
                eng_always_proxy
                    .get_settings()
                    .proxy_mode
                    .eq_ignore_ascii_case("always_proxy")
            })),
        }
    }

    pub async fn test_reconnect(self: &Arc<Self>) -> ReconnectResult {
        self.test_reconnect_with_probe(None).await
    }

    pub async fn test_reconnect_with_probe(
        self: &Arc<Self>,
        probe_url_override: Option<&str>,
    ) -> ReconnectResult {
        let settings = self.settings.read().clone();
        let hooks = self.build_reconnect_hooks();
        let cancel = Arc::new(AtomicBool::new(false));
        let res = self
            .reconnect
            .try_reconnect(
                &settings,
                &self.quotas,
                &hooks,
                "",
                &cancel,
                &self.shutting_down,
                true,
                probe_url_override,
            )
            .await;
        if res.ok {
            self.reconcile_quota_auto_resume();
            self.emit_downloads_updated(true);
        }
        res
    }

    /// Return the contents of strictly allow-listed legal documents (`"LICENSE"` or `"NOTICE"`).
    pub fn get_legal_doc(&self, name: &str) -> Result<String, String> {
        if !is_allowed_legal_doc(name) {
            return Err(
                "Invalid legal document name (only LICENSE and NOTICE are permitted)".into(),
            );
        }

        // Check exe dir, app data dir, and cwd first (exact basename only)
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            candidates.push(dir.join(name));
        }
        candidates.push(app_data_dir().join(name));
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join(name));
        }

        for path in candidates {
            if path.is_file()
                && let Ok(text) = fs::read_to_string(&path)
                && !text.trim().is_empty()
            {
                return Ok(text);
            }
        }

        // Compile-time embedded fallback
        match name {
            "LICENSE" => Ok(EMBEDDED_LICENSE.to_string()),
            "NOTICE" => Ok(EMBEDDED_NOTICE.to_string()),
            _ => Err("Invalid legal document name".into()),
        }
    }

    /// Idempotent clean shutdown: cancels all workers, extractions, grabber analyzers, and
    /// capture browser, releases any OS sleep inhibitor, awaits active background tasks with a
    /// bounded timeout, stops BitTorrent sessions, and checkpoints SQLite cleanly.
    pub async fn shutdown(&self) {
        if self.shutting_down.swap(true, Ordering::SeqCst) {
            return;
        }
        info!("Shutting down AetherEngine...");
        self.scheduler_notify.notify_waiters();
        // Release OS sleep inhibitor immediately on shutdown
        let _ = self.sleep_inhibitor.lock().take();
        // Clear capture handoff callback to avoid triggering new probes during teardown
        self.capture.set_download_handoff_callback(None);

        // Hold `downloads.read()` barrier while signalling `coord` (preserving global lock order
        // `downloads -> coord`) so any concurrent `schedule_queued_downloads`, `force_start_download`,
        // or `set_archive_password` holding `downloads.write()` either finishes registering before
        // `signal_shutdown_all()` or observes `shutting_down == true` inside `downloads.write()`.
        let task_exits: Vec<ExitSignal> = {
            let _downloads_barrier = self.downloads.read();
            self.coord.lock().signal_shutdown_all()
        };

        // Abort all in-flight LinkGrabber analyzer tasks
        self.grab_generation.fetch_add(1, Ordering::SeqCst);
        let grab_handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut gt = self.grab_tasks.lock();
            let mut handles = Vec::with_capacity(gt.len());
            for (_, cancel_tok, handle) in gt.drain(..) {
                cancel_tok.store(true, Ordering::Release);
                handle.abort();
                handles.push(handle);
            }
            handles
        };

        // Fail any pending pre-intercept verdicts cleanly so Chromium never hangs
        {
            let mut txs = self.preintercept_txs.lock();
            for (_, tx) in txs.drain() {
                let _ = tx.send(CapturePreInterceptVerdict::Rejected {
                    reason: "Application shutting down".into(),
                });
            }
        }

        // Stop ticker task and any in-flight startup local proxy discovery scan
        let ticker = self.ticker_handle.lock().take();
        if let Some(handle) = ticker {
            handle.abort();
            let _ = handle.await;
        }
        let proxy_scan = self.proxy_scan_handle.lock().take();
        if let Some(handle) = proxy_scan {
            handle.abort();
            let _ = handle.await;
        }

        // Shut down Chromium capture browser first so any capture bridge wakes & exits cleanly
        self.capture.shutdown().await;

        let capture_handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut ch = self.capture_bridge_handles.lock();
            ch.drain(..).collect()
        };

        // Await active workers, extractions, grabber tasks, and capture bridges (bounded timeout)
        // BEFORE shutting down BitTorrent and checkpointing SQLite!
        let _ = tokio::time::timeout(TASK_EXIT_WAIT_TIMEOUT, async move {
            let wait_tasks = join_all(task_exits.iter().map(ExitSignal::wait));
            let wait_grab = join_all(grab_handles);
            let wait_cap = join_all(capture_handles);
            tokio::join!(wait_tasks, wait_grab, wait_cap);
        })
        .await;

        // Shut down BitTorrent sessions
        self.torrents.shutdown().await;

        // Flush any unpersisted peak speed improvement before checkpointing SQLite
        let cur_peak = self.peak_speed_bps();
        let persisted_peak = f64::from_bits(self.persisted_peak_speed_bps.load(Ordering::Acquire));
        if cur_peak > persisted_peak {
            self.persist_lifetime_stats();
        }

        // Checkpoint SQLite WAL cleanly
        self.db.close_clean();
        debug!("AetherEngine shutdown complete");
    }

    /// Fetch remote image thumbnail bytes strictly obeying SSRF validation, active proxy route
    /// policy, bounded timeouts, and a hard byte cap so UI frontends never depend on `aether-net`.
    pub async fn fetch_remote_thumbnail_bytes(
        &self,
        url: &str,
        max_bytes: usize,
        timeout_secs: u64,
    ) -> Option<Vec<u8>> {
        if self.shutting_down.load(Ordering::Acquire)
            || !is_valid_remote_http_url(url)
            || max_bytes == 0
        {
            return None;
        }
        let settings = self.get_settings();
        let route = match self.proxies.pick_route(
            &settings,
            &self.quotas,
            url,
            "",
            "",
            &HashSet::new(),
            None,
        ) {
            Ok(r) => r,
            Err(e) => {
                let scrubbed_url = url::Url::parse(url)
                    .map(|mut u| {
                        let _ = u.set_username("");
                        let _ = u.set_password(None);
                        u.set_query(None);
                        u.set_fragment(None);
                        u.to_string()
                    })
                    .unwrap_or_else(|_| "<url>".to_string());
                let redacted_err = redact_proxy_secrets(&e.to_string(), &[]);
                debug!(
                    "Skipping thumbnail fetch for {scrubbed_url} (route policy): {redacted_err}"
                );
                return None;
            }
        };

        let mut cfg = HttpClientConfig::for_target(
            url,
            route.proxy_url.as_deref(),
            route.local_address.as_deref(),
        );
        let timeout = Duration::from_secs(timeout_secs.max(1));
        cfg.connect_timeout = timeout;
        cfg.read_timeout = Some(timeout);
        cfg.timeout = Some(timeout);
        cfg.identity_encoding = false;
        cfg.trust_env_proxy = false;

        let client = get_or_build_http_client(&cfg).ok()?;
        let mut headers = HashMap::new();
        headers.insert(
            "Accept".to_string(),
            "image/webp,image/jpeg,image/png,image/*;q=0.8".to_string(),
        );

        let enforce_hop_guard =
            settings.proxy_mode.eq_ignore_ascii_case("always_proxy") && route.proxy_url.is_none();
        let bypass_debrid = settings.proxy_bypass_debrid;
        let hop_guard_fn = move |hop: &str| -> std::result::Result<(), String> {
            if is_loopback_url(hop) || (bypass_debrid && is_debrid_cdn_url(hop)) {
                Ok(())
            } else {
                Err("Always Use Proxy Pool blocked unproxied redirect hop".to_string())
            }
        };
        let hop_guard: Option<RedirectHopGuard<'_>> = if enforce_hop_guard {
            Some(&hop_guard_fn as RedirectHopGuard<'_>)
        } else {
            None
        };

        let rr = send_with_redirects_guarded(
            &client,
            Method::GET,
            url,
            &headers,
            true,
            route.proxy_url.as_deref(),
            None,
            hop_guard,
        )
        .await
        .ok()?;

        if !rr.response.status().is_success() {
            return None;
        }
        if rr
            .response
            .content_length()
            .is_some_and(|len| len > max_bytes as u64)
        {
            return None;
        }

        let mut bytes = Vec::with_capacity(32 * 1024);
        let mut stream = rr.response.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.ok()?;
            if bytes.len().saturating_add(chunk.len()) > max_bytes {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.is_empty() { None } else { Some(bytes) }
    }
}

fn fnv_mix_u64(hash: &mut u64, val: u64) {
    for b in val.to_le_bytes() {
        *hash ^= b as u64;
        *hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
}

fn fnv_mix_str(hash: &mut u64, s: &str) {
    fnv_mix_u64(hash, s.len() as u64);
    for &b in s.as_bytes() {
        *hash ^= b as u64;
        *hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
}

/// Compute a deterministic snapshot fingerprint for UI dedup.
/// Includes current unix second whenever any quota is actively cooling down,
/// live route/seeding telemetry (`route_id`, `upload_bps`, `seeders`, `peers`),
/// and rolling sparkline samples (`speed_history`).
pub(crate) fn compute_snapshot_fingerprint(snap: &EngineSnapshot) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    fnv_mix_u64(&mut h, snap.downloads.len() as u64);
    fnv_mix_u64(&mut h, snap.active_count as u64);
    fnv_mix_u64(&mut h, snap.queued_count as u64);
    fnv_mix_u64(&mut h, snap.total_speed_bps.max(0.0).round() as u64);
    fnv_mix_u64(&mut h, snap.peak_speed_bps.max(0.0).round() as u64);
    fnv_mix_u64(&mut h, snap.disk_free_bytes);
    fnv_mix_u64(&mut h, snap.disk_total_bytes);
    fnv_mix_u64(&mut h, snap.lifetime_biggest_bytes);
    fnv_mix_u64(&mut h, snap.lifetime_total_bytes);
    fnv_mix_u64(&mut h, snap.lifetime_completed_count);
    fnv_mix_u64(&mut h, snap.quotas.active_cooldowns as u64);
    fnv_mix_u64(&mut h, snap.quotas.active_route_cooldowns as u64);
    fnv_mix_u64(&mut h, snap.quotas.next_reset_seconds);

    let now_secs = unix_now_f64();
    let any_quota_cooling = snap.quotas.active_route_cooldowns > 0
        || snap.quotas.active_cooldowns > 0
        || snap.downloads.iter().any(|d| d.quota_reset_at > now_secs);
    if any_quota_cooling {
        fnv_mix_u64(&mut h, now_secs as u64);
    }
    for host in &snap.quotas.hosts {
        fnv_mix_u64(&mut h, host.used_bytes);
        fnv_mix_u64(&mut h, host.remaining_seconds);
        fnv_mix_u64(&mut h, host.route_cooldowns.len() as u64);
    }

    fnv_mix_u64(&mut h, snap.speed_history.len() as u64);
    for &sample in &snap.speed_history {
        let scaled = if sample.is_finite() && sample > 0.0 {
            (sample * 10.0).ceil() as u64
        } else {
            0
        };
        fnv_mix_u64(&mut h, scaled);
    }

    for d in &snap.downloads {
        fnv_mix_str(&mut h, &d.id);
        fnv_mix_u64(&mut h, d.status as u64);
        fnv_mix_str(&mut h, &d.filename);
        fnv_mix_u64(&mut h, d.downloaded_bytes);
        fnv_mix_u64(&mut h, d.total_bytes);
        fnv_mix_u64(&mut h, d.uploaded_bytes);
        fnv_mix_u64(&mut h, d.speed_bps.max(0.0).round() as u64);
        fnv_mix_u64(&mut h, d.upload_bps.max(0.0).round() as u64);
        fnv_mix_u64(&mut h, d.eta_seconds);
        fnv_mix_u64(&mut h, d.seeders as u64);
        fnv_mix_u64(&mut h, d.peers as u64);
        fnv_mix_u64(&mut h, (d.share_ratio.max(0.0) * 100.0).round() as u64);
        fnv_mix_u64(&mut h, d.seeding_elapsed_secs.max(0.0).round() as u64);
        fnv_mix_str(&mut h, &d.quality_label);
        fnv_mix_u64(&mut h, d.chunks.len() as u64);
        for c in &d.chunks {
            fnv_mix_u64(&mut h, c.current);
            fnv_mix_u64(&mut h, c.start);
            fnv_mix_u64(&mut h, c.end);
        }
        fnv_mix_str(&mut h, &d.route_id);
        fnv_mix_str(&mut h, &d.route_label);
        fnv_mix_u64(&mut h, d.quota_reset_at.max(0.0) as u64);
        fnv_mix_str(&mut h, &d.error);
        fnv_mix_str(&mut h, &d.extracted_dir);
        fnv_mix_str(&mut h, &d.sha256);
        fnv_mix_u64(&mut h, d.priority as u64);
        fnv_mix_u64(&mut h, u64::from(d.password_protected));
        fnv_mix_u64(&mut h, u64::from(d.auto_extract));
    }
    h
}

/// Scrub credentials, query parameters, and URL fragments (e.g. MEGA keys, signed CDN tokens)
/// before emitting any URL to application logs.
pub(crate) fn scrub_url_for_log(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(mut parsed) = url::Url::parse(trimmed) {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        return redact_proxy_secrets(parsed.as_str(), &[]);
    }
    let stripped = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    redact_proxy_secrets(stripped, &[])
}

/// Sanitize a display route label helper used across engine submodules.
pub(crate) fn clean_route_label(route_id: &str, label: &str) -> String {
    if route_id == "direct" || route_id.is_empty() {
        String::new()
    } else {
        sanitize_route_label(label)
    }
}

/// Safely delete `path` only when it is strictly contained inside `canon_root`,
/// without ever dereferencing a leaf symlink or NTFS junction.
///
/// - Canonicalizes `path.parent()` and requires `canon_parent == canon_root ||
///   canon_parent.starts_with(canon_root)` so parent-directory symlinks escaping `canon_root`
///   can never be traversed.
/// - Inspects the un-dereferenced leaf (`canon_parent.join(leaf_name)`, which also strips any
///   trailing separator so POSIX `lstat` cannot dereference a directory symlink) via
///   `fs::symlink_metadata`, handling broken symlinks cleanly too.
/// - If the leaf is a symlink or NTFS junction, removes ONLY the link itself via `safe_unlink`
///   without ever canonicalizing or touching its target.
/// - Otherwise canonicalizes the leaf, verifies `canon != canon_root && canon.starts_with(canon_root)`,
///   and deletes via `safe_rmtree` (only when `meta.is_dir() && allow_dir_rmtree`) or `safe_unlink`.
pub(crate) fn safe_delete_contained_path(path: &Path, canon_root: &Path, allow_dir_rmtree: bool) {
    let Some(leaf_name) = path.file_name() else {
        return;
    };
    let Some(parent) = path.parent() else {
        return;
    };
    let Ok(canon_parent) = fs::canonicalize(win_long_fs_path(parent)) else {
        return;
    };
    if canon_parent != canon_root && !canon_parent.starts_with(canon_root) {
        return;
    }
    let leaf_path = canon_parent.join(leaf_name);
    let long_p = win_long_fs_path(&leaf_path);
    let Ok(meta) = fs::symlink_metadata(&long_p) else {
        return;
    };
    if meta.file_type().is_symlink() {
        let _ = safe_unlink(&leaf_path);
        return;
    }
    let Ok(canon) = fs::canonicalize(&long_p) else {
        return;
    };
    if canon == canon_root || !canon.starts_with(canon_root) {
        return;
    }
    if meta.is_dir() {
        if allow_dir_rmtree {
            let _ = safe_rmtree(&canon);
        }
    } else {
        let _ = safe_unlink(&canon);
    }
}

/// Normalize a save directory path for cross-platform collision checks
/// (canonicalized when present, lexically normalized otherwise; case-insensitive on Windows/macOS).
pub(crate) fn normalized_save_dir_key(dir: &Path) -> String {
    let resolved = fs::canonicalize(win_long_fs_path(dir))
        .or_else(|_| {
            let lex = lexical_normalize_path(dir);
            fs::canonicalize(win_long_fs_path(&lex))
        })
        .unwrap_or_else(|_| lexical_normalize_path(dir));
    let s = strip_win_long_prefix(&resolved)
        .to_string_lossy()
        .into_owned();
    #[cfg(any(windows, target_os = "macos"))]
    {
        s.to_lowercase()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        s
    }
}

/// Cached variant of [`normalized_save_dir_key`] avoiding repeated `fs::canonicalize()` syscalls.
pub(crate) fn normalized_save_dir_key_cached(
    cache: &mut HashMap<String, String>,
    raw_dir: &str,
) -> String {
    if let Some(hit) = cache.get(raw_dir) {
        return hit.clone();
    }
    let norm = normalized_save_dir_key(Path::new(raw_dir));
    cache.insert(raw_dir.to_string(), norm.clone());
    norm
}

/// Normalize a sanitized filename for cross-platform collision checks
/// (case-insensitive on Windows/macOS, exact on Linux/other Unix).
pub(crate) fn normalized_filename_key(filename: &str) -> String {
    let clean = sanitize_filename(filename);
    #[cfg(any(windows, target_os = "macos"))]
    {
        clean.to_lowercase()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        clean
    }
}

/// Choose a unique target filename in `dir` that collides neither with existing files/`.aetherpart`
/// on disk nor with any normalized filename in `occupied_norm_names`.
pub(crate) fn unique_filename_avoiding_set(
    dir: &Path,
    desired: &str,
    occupied_norm_names: &HashSet<String>,
) -> String {
    let base = sanitize_filename(desired);
    let is_free = |name: &str| -> bool {
        let norm = normalized_filename_key(name);
        if occupied_norm_names.contains(&norm) {
            return false;
        }
        let p = dir.join(name);
        !win_long_fs_path(&p).exists() && !win_long_fs_path(&part_path(&p)).exists()
    };
    if is_free(&base) {
        return base;
    }
    let ext = extract_compound_ext(&base);
    let stem = &base[..base.len() - ext.len()];
    for n in 1u32..10_000 {
        let suffix = format!(" ({n}){ext}");
        let max_stem = 215usize.saturating_sub(suffix.len());
        let mut end = max_stem.min(stem.len());
        while end > 0 && !stem.is_char_boundary(end) {
            end -= 1;
        }
        let name = format!("{}{suffix}", &stem[..end]);
        if is_free(&name) {
            return name;
        }
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn clear_completed_cleans_all_auxiliary_maps_and_orphaned_set_passwords() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let mut done_item = DownloadItem::new(
            "https://example.com/archive.zip.001".into(),
            "archive.zip.001".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        done_item.status = DownloadStatus::Completed;
        let id = done_item.id.clone();
        engine.db.upsert_download(&done_item, true).unwrap();
        engine.downloads.write().insert(id.clone(), done_item);

        // Seed every auxiliary map with stale state for `id`
        let set_key = format!(
            "{}::archive",
            crate::archives_ctrl::canonical_dir_string(&dl_dir)
        );
        {
            let mut coord = engine.coord.lock();
            coord.set_stop_seed(&id, true);
            coord.set_item_password(&id, "pw123".into());
            coord.set_passwords.insert(set_key.clone(), "pw123".into());
            coord.set_downloaded_ready(&id, true);
            coord.bind_browser_stream("g-stale".into(), id.clone());
        }
        let _ = engine.register_browser_stream_tokens(&id);

        let cleared = engine.clear_completed().unwrap();
        assert_eq!(cleared, 1);
        assert!(engine.downloads.read().is_empty());
        {
            let coord = engine.coord.lock();
            assert!(!coord.has_any_stop_seed());
            assert!(!coord.has_any_item_password());
            assert!(coord.set_passwords.is_empty());
            assert!(!coord.has_any_downloaded_ready());
            assert_eq!(coord.active_worker_count(), 0);
            assert!(!coord.has_any_browser_stream());
            assert_eq!(coord.tracked_download_slots(), 0);
        }
    }

    #[test]
    fn force_emit_updates_last_fingerprint_for_subsequent_dedup() {
        let dir = tempdir().unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        let mut rx = engine.subscribe();

        // Force emit must still update `last_emitted_sig`
        engine.emit_downloads_updated(true);
        assert!(engine.last_emitted_sig.lock().is_some());
        assert!(rx.try_recv().is_ok());

        // Immediately following non-force emit with identical idle state must be deduplicated
        engine.emit_downloads_updated(false);
        assert!(
            rx.try_recv().is_err(),
            "non-force emit immediately after force emit with identical state must deduplicate"
        );
    }

    #[test]
    fn unique_filename_avoiding_set_and_dir_normalization_handle_disk_and_tracked() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        // Equivalent paths normalize identically
        let dotted = dl_dir.join(".").join("sub").join("..");
        assert_eq!(
            normalized_save_dir_key(&dl_dir),
            normalized_save_dir_key(&dotted)
        );

        // Pre-populate both disk files (`.aetherpart` and target) and tracked names
        fs::write(dl_dir.join("backup.tar.gz.aetherpart"), b"partial").unwrap();
        fs::write(dl_dir.join("backup (1).tar.gz"), b"done").unwrap();
        let mut occupied = HashSet::new();
        occupied.insert(normalized_filename_key("backup (2).tar.gz"));

        let chosen = unique_filename_avoiding_set(&dl_dir, "backup.tar.gz", &occupied);
        assert_eq!(chosen, "backup (3).tar.gz");
    }

    #[tokio::test]
    async fn enqueue_items_deduplicates_colliding_filenames_against_tracked_and_batch() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();

        // Seed an existing Paused download owning `archive.zip`
        let mut paused = DownloadItem::new(
            "https://example.com/a/archive.zip".into(),
            "archive.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        paused.status = DownloadStatus::Paused;
        let paused_id = paused.id.clone();
        engine.db.upsert_download(&paused, true).unwrap();
        engine.downloads.write().insert(paused_id.clone(), paused);

        // Also seed an unrelated file `archive (1).zip` on disk
        fs::write(dl_dir.join("archive (1).zip"), b"existing-on-disk").unwrap();

        // Enqueue a batch of two items both named `archive.zip` (using a non-canonical save_dir path)
        let alt_dir = dl_dir.join(".").to_string_lossy().into_owned();
        let mut i1 = DownloadItem::new(
            "https://example.com/b/archive.zip".into(),
            "archive.zip".into(),
            alt_dir.clone(),
        );
        i1.status = DownloadStatus::Paused; // keep paused so scheduler doesn't hit network
        let mut i2 = DownloadItem::new(
            "https://example.com/c/archive.zip".into(),
            "archive.zip".into(),
            alt_dir,
        );
        i2.status = DownloadStatus::Paused;
        let ids = engine.enqueue_items(vec![i1, i2]).unwrap();

        {
            let map = engine.downloads.read();
            assert_eq!(map.get(&paused_id).unwrap().filename, "archive.zip");
            assert_eq!(map.get(&ids[0]).unwrap().filename, "archive (2).zip");
            assert_eq!(map.get(&ids[1]).unwrap().filename, "archive (3).zip");
        }

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn enqueue_items_deduplicates_over_completed_item() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();

        // Seed a Completed item owning `report.pdf` WITHOUT creating it on disk so we prove
        // `enqueue_items` checks tracked Completed entries in `self.downloads`.
        let mut completed = DownloadItem::new(
            "https://example.com/a/report.pdf".into(),
            "report.pdf".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        completed.status = DownloadStatus::Completed;
        let completed_id = completed.id.clone();
        engine.db.upsert_download(&completed, true).unwrap();
        engine
            .downloads
            .write()
            .insert(completed_id.clone(), completed);

        let mut incoming = DownloadItem::new(
            "https://example.com/b/report.pdf".into(),
            "report.pdf".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        incoming.status = DownloadStatus::Paused;
        let ids = engine.enqueue_items(vec![incoming]).unwrap();

        {
            let map = engine.downloads.read();
            assert_eq!(map.get(&completed_id).unwrap().filename, "report.pdf");
            assert_eq!(
                map.get(&ids[0]).unwrap().filename,
                "report (1).pdf",
                "enqueue_items MUST allocate a unique filename when colliding with a Completed item"
            );
        }

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn remove_download_delete_file_never_deletes_sibling_file_part_or_extracted_dir() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let ext_dir = dl_dir.join("bundle_extracted");
        fs::create_dir_all(&ext_dir).unwrap();
        let target_file = dl_dir.join("bundle.zip");
        let part_file = dl_dir.join("bundle.zip.aetherpart");
        let extracted_inner = ext_dir.join("readme.txt");
        fs::write(&target_file, b"completed-sibling-data").unwrap();
        fs::write(&part_file, b"partial-sibling-data").unwrap();
        fs::write(&extracted_inner, b"extracted-sibling-data").unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // Insert two sibling records referencing the same normalized file & extracted_dir
        let mut sib_a = DownloadItem::new(
            "https://example.com/a/bundle.zip".into(),
            "bundle.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        sib_a.status = DownloadStatus::Completed;
        sib_a.extracted_dir = ext_dir.to_string_lossy().into_owned();
        let id_a = sib_a.id.clone();

        let mut sib_b = DownloadItem::new(
            "https://example.com/b/bundle.zip".into(),
            "bundle.zip".into(),
            dl_dir.join(".").to_string_lossy().into_owned(),
        );
        sib_b.status = DownloadStatus::Paused;
        sib_b.extracted_dir = ext_dir.join(".").to_string_lossy().into_owned();
        let id_b = sib_b.id.clone();

        engine.db.upsert_download(&sib_a, true).unwrap();
        engine.db.upsert_download(&sib_b, true).unwrap();
        {
            let mut map = engine.downloads.write();
            map.insert(id_a.clone(), sib_a);
            map.insert(id_b.clone(), sib_b);
        }

        // Removing sibling A with delete_file=true MUST preserve target, .aetherpart, and extracted_dir!
        assert!(engine.remove_download(&id_a, true).await);
        assert!(
            target_file.is_file(),
            "sibling target file MUST NOT be deleted when another tracked download owns it"
        );
        assert!(
            part_file.is_file(),
            "sibling .aetherpart MUST NOT be deleted when another tracked download owns it"
        );
        assert!(
            extracted_inner.is_file(),
            "sibling extracted_dir MUST NOT be deleted when another tracked download owns it"
        );

        // Removing the final remaining owner B with delete_file=true cleans everything up normally
        assert!(engine.remove_download(&id_b, true).await);
        assert!(!target_file.exists());
        assert!(!part_file.exists());
        assert!(!ext_dir.exists());

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn pause_download_and_redownload_item_detach_browser_stream_and_preserve_webkit_resolved_url()
     {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.max_concurrent = 1;
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();

        // Fill max_concurrent=1 with a blocker so redownload_item leaves items Queued cleanly
        let mut blocker = DownloadItem::new(
            "https://example.com/blocker.bin".into(),
            "blocker.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        blocker.status = DownloadStatus::Downloading;
        let blocker_id = blocker.id.clone();
        engine.db.upsert_download(&blocker, true).unwrap();
        engine.downloads.write().insert(blocker_id.clone(), blocker);

        let filehost_url = "https://rapidgator.net/file/abcdef123456/demo.zip.html";
        assert!(
            aether_resolvers::is_file_host(filehost_url),
            "test URL must match is_file_host()"
        );

        // Part A: `pause_download` detaches `browser_stream_ids` and cleans synthetic webkit tokens
        let mut wk_pause = DownloadItem::new(
            filehost_url.into(),
            "demo.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        wk_pause.engine = "webkit".into();
        wk_pause.quality_label = "Browser Stream".into();
        wk_pause.resolved_url = "https://cdn.example.com/direct/demo.zip".into();
        wk_pause.status = DownloadStatus::Downloading;
        let pause_id = wk_pause.id.clone();
        engine.db.upsert_download(&wk_pause, true).unwrap();
        {
            let mut map = engine.downloads.write();
            map.insert(pause_id.clone(), wk_pause);
            engine
                .coord
                .lock()
                .bind_browser_stream("guid-pause-detach".into(), pause_id.clone());
            let _ = engine.register_browser_stream_tokens(&pause_id);
        }

        assert!(engine.pause_download(&pause_id));
        {
            let coord = engine.coord.lock();
            assert!(
                !coord.has_browser_stream("guid-pause-detach"),
                "pause_download MUST detach browser_stream_ids"
            );
            assert!(!coord.has_worker(&pause_id));
            assert!(coord.last_progress_at(&pause_id).is_none());
        }
        assert_eq!(
            engine.downloads.read().get(&pause_id).unwrap().status,
            DownloadStatus::Paused
        );

        // Simulate a subsequent HTTP resume owning `pause_id` when late BrowserStreamFinished arrives
        {
            let mut map = engine.downloads.write();
            map.get_mut(&pause_id).unwrap().status = DownloadStatus::Downloading;
        }
        let resumed_reg = engine.register_worker_task(&pause_id);
        let staged = stage_dir.join("demo.part");
        fs::write(&staged, b"stale-browser-stream-bytes").unwrap();
        engine
            .handle_browser_stream_finished(
                "guid-pause-detach",
                staged.clone(),
                "demo.zip".into(),
                26,
            )
            .await;
        assert!(
            !staged.exists(),
            "late BrowserStreamFinished after pause_download must unlink staging_path"
        );
        assert!(
            engine.is_current_worker(&pause_id, resumed_reg.run_id),
            "late BrowserStreamFinished must NOT collide with a subsequent resumed worker"
        );
        assert_eq!(
            engine.downloads.read().get(&pause_id).unwrap().status,
            DownloadStatus::Downloading
        );
        drop(ActiveTaskGuard::worker(
            Arc::clone(&engine),
            pause_id.clone(),
            resumed_reg.run_id,
            resumed_reg.exit_guard,
        ));

        // Part B: `redownload_item` detaches `browser_stream_ids` AND preserves `resolved_url` for `webkit`
        let mut wk_redl = DownloadItem::new(
            filehost_url.into(),
            "pack.rar".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        wk_redl.engine = "webkit".into();
        wk_redl.quality_label = "Browser Stream".into();
        wk_redl.resolved_url = "https://cdn.example.com/direct/pack.rar".into();
        wk_redl.status = DownloadStatus::Downloading;
        let redl_id = wk_redl.id.clone();
        engine.db.upsert_download(&wk_redl, true).unwrap();
        {
            let mut map = engine.downloads.write();
            map.insert(redl_id.clone(), wk_redl);
            engine
                .coord
                .lock()
                .bind_browser_stream("guid-redl-detach".into(), redl_id.clone());
            let _ = engine.register_browser_stream_tokens(&redl_id);
        }

        // Also seed a normal HTTP filehoster item to verify its resolved_url IS still cleared
        let mut http_redl = DownloadItem::new(
            filehost_url.into(),
            "plain.rar".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        http_redl.engine = "http".into();
        http_redl.resolved_url = "https://cdn.example.com/direct/plain.rar".into();
        http_redl.status = DownloadStatus::Failed;
        let http_id = http_redl.id.clone();
        engine.db.upsert_download(&http_redl, true).unwrap();
        engine.downloads.write().insert(http_id.clone(), http_redl);

        assert!(engine.redownload_item(&redl_id).await);
        assert!(engine.redownload_item(&http_id).await);
        assert!(
            !engine.coord.lock().has_browser_stream("guid-redl-detach"),
            "redownload_item MUST detach browser_stream_ids"
        );
        {
            let map = engine.downloads.read();
            let wk = map.get(&redl_id).unwrap();
            assert_eq!(wk.status, DownloadStatus::Queued);
            assert_eq!(
                wk.resolved_url, "https://cdn.example.com/direct/pack.rar",
                "redownload_item MUST preserve resolved_url for webkit filehoster downloads"
            );
            let hp = map.get(&http_id).unwrap();
            assert_eq!(hp.status, DownloadStatus::Queued);
            assert!(
                hp.resolved_url.is_empty(),
                "redownload_item should still clear stale resolved_url for regular HTTP filehoster downloads"
            );
        }

        engine.shutdown().await;
    }

    #[cfg(unix)]
    #[test]
    fn normalized_save_dir_key_canonicalizes_symlink_via_lexical_fallback() {
        let dir = tempdir().unwrap();
        let real_dir = dir.path().join("real_downloads");
        fs::create_dir_all(&real_dir).unwrap();
        let link_dir = dir.path().join("link_downloads");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        // Direct canonicalize fails because `nonexistent_sub` doesn't exist,
        // so lexical normalization collapses `nonexistent_sub/..` and then canonicalizes the symlink.
        let tricky = link_dir.join("nonexistent_sub").join("..");
        assert_eq!(
            normalized_save_dir_key(&real_dir),
            normalized_save_dir_key(&tricky)
        );
    }

    #[tokio::test]
    async fn redownload_item_rejects_and_removes_pending_preintercept_verdict() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.max_concurrent = 1;
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();

        // Fill max_concurrent=1 with a blocker so redownload_item leaves the restarted item Queued.
        let mut blocker = DownloadItem::new(
            "https://example.com/blocker.bin".into(),
            "blocker.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        blocker.status = DownloadStatus::Downloading;
        let blocker_id = blocker.id.clone();
        engine.db.upsert_download(&blocker, true).unwrap();
        engine.downloads.write().insert(blocker_id.clone(), blocker);

        let mut captured = DownloadItem::new(
            "https://host.example/file/preintercept".into(),
            "captured.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        captured.engine = "http".into();
        captured.quality_label = "Captured".into();
        captured.status = DownloadStatus::Queued;
        let cap_id = captured.id.clone();
        engine.db.upsert_download(&captured, true).unwrap();
        engine.downloads.write().insert(cap_id.clone(), captured);

        let (tx, rx) = oneshot::channel();
        engine.preintercept_txs.lock().insert(cap_id.clone(), tx);

        assert!(engine.redownload_item(&cap_id).await);
        assert!(
            !engine.preintercept_txs.lock().contains_key(&cap_id),
            "redownload_item MUST remove pending preintercept_txs entry"
        );

        let verdict = tokio::time::timeout(Duration::from_secs(1), rx)
            .await
            .expect("pre-intercept verdict channel must resolve immediately without hanging")
            .expect("pre-intercept sender must send Rejected verdict");
        assert_eq!(
            verdict,
            CapturePreInterceptVerdict::Rejected {
                reason: "Download restarted by user".into(),
            }
        );

        engine.shutdown().await;
    }

    #[test]
    fn no_runtime_guards_prevent_wedging_and_start_background_tasks_captures_entered_handle() {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "test must run on a plain OS thread outside Tokio"
        );
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_discover_local_proxies = false;
                s.auto_open_capture = true;
                s.notifications = false;
            })
            .unwrap();

        // 1. Without any runtime attached, schedule_queued_downloads & maybe_trigger_auto_open_capture
        //    must return false cleanly without mutating download status or launch flags.
        let mut item = DownloadItem::new(
            "data:text/plain;base64,T0s=".into(),
            "queued.txt".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.engine = "data".into();
        item.status = DownloadStatus::Queued;
        let id = item.id.clone();
        engine.downloads.write().insert(id.clone(), item);

        assert!(!engine.schedule_queued_downloads());
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().status,
            DownloadStatus::Queued,
            "schedule_queued_downloads without runtime must not wedge item in Downloading"
        );
        assert_eq!(engine.active_worker_count(), 0);

        let batch_flag = AtomicBool::new(false);
        assert!(!engine.maybe_trigger_auto_open_capture(
            "https://example.com/gate",
            "g1",
            &batch_flag
        ));
        assert!(!batch_flag.load(Ordering::Acquire));
        assert!(!engine.auto_capture_launching.load(Ordering::Acquire));

        // 2. Calling start_background_tasks() inside `rt.enter()` captures `rt_handle`
        //    so subsequent calls AFTER dropping the EnterGuard still work off-Tokio.
        let rt = tokio::runtime::Runtime::new().unwrap();
        {
            let _guard = rt.enter();
            engine.start_background_tasks();
        }
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "EnterGuard must have been dropped"
        );
        assert!(
            engine.runtime_handle().is_some(),
            "start_background_tasks inside rt.enter() must capture rt_handle"
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if engine.downloads.read().get(&id).map(|d| d.status) == Some(DownloadStatus::Completed)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().status,
            DownloadStatus::Completed
        );
        assert_eq!(fs::read_to_string(dl_dir.join("queued.txt")).unwrap(), "OK");

        rt.block_on(engine.shutdown());
    }

    #[tokio::test]
    async fn compute_sha256_rejects_non_completed_items_and_toctou_mutations() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let target = dl_dir.join("payload.bin");
        fs::write(&target, b"original-payload-v1").unwrap();
        let expected_v1 = compute_file_sha256(&target).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let mut item = DownloadItem::new(
            "https://example.com/payload.bin".into(),
            "payload.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        let id = item.id.clone();
        item.completed_at = Some(1_700_000_000.0);

        // 1. Non-completed statuses MUST be rejected even when the file exists on disk.
        for status in [
            DownloadStatus::Queued,
            DownloadStatus::Downloading,
            DownloadStatus::Paused,
            DownloadStatus::Failed,
            DownloadStatus::Extracting,
            DownloadStatus::Seeding,
        ] {
            item.status = status;
            item.sha256.clear();
            engine.db.upsert_download(&item, true).unwrap();
            engine.downloads.write().insert(id.clone(), item.clone());

            let err = engine
                .compute_sha256(&id)
                .await
                .expect_err("compute_sha256 must reject non-completed downloads");
            assert!(
                err.to_string().contains("not completed"),
                "unexpected error for {status:?}: {err}"
            );
            assert!(
                engine.downloads.read().get(&id).unwrap().sha256.is_empty(),
                "non-completed item must not get sha256 mutated"
            );
        }

        // 2. Happy path on a Completed item computes and persists SHA-256.
        item.status = DownloadStatus::Completed;
        item.sha256.clear();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(id.clone(), item.clone());

        let got = engine.compute_sha256(&id).await.unwrap();
        assert_eq!(got, expected_v1);
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().sha256,
            expected_v1
        );
        assert_eq!(
            engine
                .db
                .load_downloads()
                .unwrap()
                .into_iter()
                .find(|d| d.id == id)
                .unwrap()
                .sha256,
            expected_v1
        );

        // Helper to run `compute_sha256_with` paused mid-hash while `mutate` updates engine state.
        async fn run_toctou_case<M>(
            engine: &Arc<AetherEngine>,
            id: &str,
            mutate: M,
        ) -> Result<String>
        where
            M: FnOnce(&Arc<AetherEngine>),
        {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
            let eng_task = Arc::clone(engine);
            let id_owned = id.to_string();
            let handle = tokio::spawn(async move {
                eng_task
                    .compute_sha256_with(&id_owned, move |tp| {
                        let d = compute_file_sha256(&tp)?;
                        let _ = started_tx.send(());
                        let _ = resume_rx.recv();
                        Ok(d)
                    })
                    .await
            });
            started_rx.await.unwrap();
            mutate(engine);
            resume_tx.send(()).unwrap();
            handle.await.unwrap()
        }

        // 3. TOCTOU: `completed_at` changed while hashing (e.g., fast re-download completed).
        {
            let mut map = engine.downloads.write();
            let it = map.get_mut(&id).unwrap();
            it.status = DownloadStatus::Completed;
            it.completed_at = Some(1_700_000_001.0);
            it.sha256.clear();
            engine.db.upsert_download(it, true).unwrap();
        }
        let err = run_toctou_case(&engine, &id, |eng| {
            let mut map = eng.downloads.write();
            let it = map.get_mut(&id).unwrap();
            it.completed_at = Some(1_700_000_099.0);
            it.sha256.clear();
            eng.db.upsert_download(it, false).unwrap();
        })
        .await
        .expect_err("changing completed_at mid-hash must be rejected");
        assert!(
            err.to_string()
                .contains("Download changed while computing SHA-256")
        );
        assert!(engine.downloads.read().get(&id).unwrap().sha256.is_empty());

        // 4. TOCTOU: `status` changed mid-hash (e.g., re-download started -> Queued/Downloading).
        {
            let mut map = engine.downloads.write();
            let it = map.get_mut(&id).unwrap();
            it.status = DownloadStatus::Completed;
            it.completed_at = Some(1_700_000_002.0);
            it.sha256.clear();
            engine.db.upsert_download(it, true).unwrap();
        }
        let err = run_toctou_case(&engine, &id, |eng| {
            let mut map = eng.downloads.write();
            let it = map.get_mut(&id).unwrap();
            it.status = DownloadStatus::Downloading;
            it.completed_at = None;
            it.sha256.clear();
            eng.db.upsert_download(it, false).unwrap();
        })
        .await
        .expect_err("changing status mid-hash must be rejected");
        assert!(
            err.to_string()
                .contains("Download changed while computing SHA-256")
        );
        assert!(engine.downloads.read().get(&id).unwrap().sha256.is_empty());

        // 5. TOCTOU: `filename` changed mid-hash.
        {
            let mut map = engine.downloads.write();
            let it = map.get_mut(&id).unwrap();
            it.status = DownloadStatus::Completed;
            it.completed_at = Some(1_700_000_003.0);
            it.filename = "payload.bin".into();
            it.sha256.clear();
            engine.db.upsert_download(it, true).unwrap();
        }
        let err = run_toctou_case(&engine, &id, |eng| {
            let mut map = eng.downloads.write();
            let it = map.get_mut(&id).unwrap();
            it.filename = "payload_v2.bin".into();
            it.sha256 = "new-valid-sha".into();
            eng.db.upsert_download(it, false).unwrap();
        })
        .await
        .expect_err("changing filename mid-hash must be rejected");
        assert!(
            err.to_string()
                .contains("Download changed while computing SHA-256")
        );
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().sha256,
            "new-valid-sha",
            "stale digest must NOT overwrite current sha256"
        );

        // 6. TOCTOU: `save_dir` changed mid-hash.
        let alt_dir = dir.path().join("other");
        fs::create_dir_all(&alt_dir).unwrap();
        {
            let mut map = engine.downloads.write();
            let it = map.get_mut(&id).unwrap();
            it.status = DownloadStatus::Completed;
            it.completed_at = Some(1_700_000_004.0);
            it.filename = "payload.bin".into();
            it.save_dir = dl_dir.to_string_lossy().into_owned();
            it.sha256.clear();
            engine.db.upsert_download(it, true).unwrap();
        }
        let err = run_toctou_case(&engine, &id, |eng| {
            let mut map = eng.downloads.write();
            let it = map.get_mut(&id).unwrap();
            it.save_dir = alt_dir.to_string_lossy().into_owned();
            eng.db.upsert_download(it, false).unwrap();
        })
        .await
        .expect_err("changing save_dir mid-hash must be rejected");
        assert!(
            err.to_string()
                .contains("Download changed while computing SHA-256")
        );
        assert!(engine.downloads.read().get(&id).unwrap().sha256.is_empty());

        // 7. Worker completion (e.g. data: URL) MUST clear any pre-existing stale sha256.
        let mut data_item = DownloadItem::new(
            "data:text/plain;base64,aGVsbG8=".into(),
            "fresh.txt".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        data_item.engine = "data".into();
        data_item.status = DownloadStatus::Queued;
        data_item.sha256 = "deadbeef".repeat(8);
        let data_id = data_item.id.clone();
        engine.db.upsert_download(&data_item, true).unwrap();
        engine.downloads.write().insert(data_id.clone(), data_item);

        engine.set_runtime_handle(tokio::runtime::Handle::current());
        assert!(engine.schedule_queued_downloads());
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if engine.downloads.read().get(&data_id).map(|d| d.status)
                == Some(DownloadStatus::Completed)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let finished = engine.downloads.read().get(&data_id).unwrap().clone();
        assert_eq!(finished.status, DownloadStatus::Completed);
        assert!(
            finished.sha256.is_empty(),
            "worker completion must clear any stale sha256"
        );

        // 8. Browser-stream completion MUST also clear any pre-existing stale sha256.
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&stage_dir).unwrap();
        let staged = stage_dir.join("streamed.bin");
        fs::write(&staged, b"streamed-bytes").unwrap();

        let mut stream_item = DownloadItem::new(
            "https://example.com/streamed.bin".into(),
            "streamed.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        stream_item.engine = "webkit".into();
        stream_item.status = DownloadStatus::Downloading;
        stream_item.auto_extract = false;
        stream_item.sha256 = "cafebabe".repeat(8);
        let stream_id = stream_item.id.clone();
        engine.db.upsert_download(&stream_item, true).unwrap();
        engine
            .downloads
            .write()
            .insert(stream_id.clone(), stream_item);
        engine
            .coord
            .lock()
            .bind_browser_stream("guid-sha-clear".into(), stream_id.clone());
        let _ = engine.register_browser_stream_tokens(&stream_id);

        engine
            .handle_browser_stream_finished("guid-sha-clear", staged, "streamed.bin".into(), 14)
            .await;
        let finished_stream = engine.downloads.read().get(&stream_id).unwrap().clone();
        assert_eq!(finished_stream.status, DownloadStatus::Completed);
        assert!(
            finished_stream.sha256.is_empty(),
            "browser-stream completion must clear any stale sha256"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn redownload_item_parks_during_await_clears_part_and_never_resurrects_tombstones() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.max_concurrent = 1;
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();

        // Fill max_concurrent=1 with a blocker so `redownload_item` leaves finished items Queued
        // rather than spawning real HTTP network requests.
        let mut blocker = DownloadItem::new(
            "https://example.com/blocker.bin".into(),
            "blocker.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        blocker.status = DownloadStatus::Downloading;
        let blocker_id = blocker.id.clone();
        engine.db.upsert_download(&blocker, true).unwrap();
        engine.downloads.write().insert(blocker_id.clone(), blocker);

        // 1. Parks item as `Paused` (with `quota_reset_at == 0.0`) while awaiting an active worker,
        //    then unlinks `.aetherpart`, resets all fields, queues, and persists to SQLite.
        let mut item = DownloadItem::new(
            "https://example.com/archive.bin".into(),
            "archive.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Downloading;
        item.downloaded_bytes = 4096;
        item.speed_bps = 1234.0;
        item.upload_bps = 56.0;
        item.eta_seconds = 99;
        item.error = "previous error".into();
        item.etag = "\"v1\"".into();
        item.last_modified = "Mon, 01 Jan 2024 00:00:00 GMT".into();
        item.quota_reset_at = unix_now_f64() + 300.0;
        item.completed_at = Some(1_700_000_000.0);
        item.sha256 = "abcd1234".into();
        item.extracted_dir = dl_dir.join("extracted").to_string_lossy().into_owned();
        item.uploaded_bytes = 1024;
        item.seeding_elapsed_secs = 42.0;
        item.share_ratio = 0.5;
        let id = item.id.clone();
        let part_file = part_path(&dl_dir.join("archive.bin"));
        fs::write(&part_file, b"stale-partial-bytes").unwrap();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(id.clone(), item);

        let reg = engine.register_worker_task(&id);
        let eng_redl = Arc::clone(&engine);
        let id_redl = id.clone();
        let redl_task = tokio::spawn(async move { eng_redl.redownload_item(&id_redl).await });

        // Wait until `redownload_item` has signalled cancel on the active worker.
        let deadline = Instant::now() + Duration::from_secs(2);
        while !reg.cancel_token.load(Ordering::Acquire) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(reg.cancel_token.load(Ordering::Acquire));

        // While awaiting worker exit: item MUST be parked `Paused` with `quota_reset_at == 0.0`
        // and `.aetherpart` MUST still be untouched until worker exits.
        {
            let map = engine.downloads.read();
            let parked = map.get(&id).unwrap();
            assert_eq!(parked.status, DownloadStatus::Paused);
            assert_eq!(parked.quota_reset_at, 0.0);
        }
        assert!(
            part_file.exists(),
            ".aetherpart must not be unlinked while the old worker is still running"
        );
        assert!(
            !engine.schedule_queued_downloads(),
            "scheduler must not launch a parked item during redownload await"
        );

        // Let the old worker exit so `redownload_item` proceeds to unlink, reset, queue, persist.
        drop(ActiveTaskGuard::worker(
            Arc::clone(&engine),
            id.clone(),
            reg.run_id,
            reg.exit_guard,
        ));
        assert!(redl_task.await.unwrap());

        assert!(
            !part_file.exists(),
            "redownload_item must unlink .aetherpart"
        );
        let mem = engine.downloads.read().get(&id).unwrap().clone();
        assert_eq!(mem.status, DownloadStatus::Queued);
        assert_eq!(mem.downloaded_bytes, 0);
        assert_eq!(mem.speed_bps, 0.0);
        assert_eq!(mem.upload_bps, 0.0);
        assert_eq!(mem.eta_seconds, 0);
        assert!(mem.chunks.is_empty());
        assert!(mem.error.is_empty());
        assert!(mem.etag.is_empty());
        assert!(mem.last_modified.is_empty());
        assert_eq!(mem.quota_reset_at, 0.0);
        assert!(mem.completed_at.is_none());
        assert!(mem.sha256.is_empty());
        assert!(mem.extracted_dir.is_empty());
        assert_eq!(mem.uploaded_bytes, 0);
        assert_eq!(mem.seeding_elapsed_secs, 0.0);
        assert_eq!(mem.share_ratio, 0.0);

        let db_row = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == id)
            .expect("item should be persisted in SQLite");
        assert_eq!(db_row.status, DownloadStatus::Queued);
        assert_eq!(db_row.downloaded_bytes, 0);
        assert!(db_row.sha256.is_empty());

        // 2. Concurrent `remove_download(id)` while `redownload_item` awaits worker exit:
        //    `redownload_item` must observe removal, return `false`, and NEVER resurrect the
        //    SQLite row or unlink a replacement sibling's `.aetherpart`.
        let mut race_item = DownloadItem::new(
            "https://example.com/raced.bin".into(),
            "raced.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        race_item.status = DownloadStatus::Downloading;
        let race_id = race_item.id.clone();
        let race_part = part_path(&dl_dir.join("raced.bin"));
        fs::write(&race_part, b"initial-part").unwrap();
        engine.db.upsert_download(&race_item, true).unwrap();
        engine.downloads.write().insert(race_id.clone(), race_item);

        let reg2 = engine.register_worker_task(&race_id);
        let eng_r2 = Arc::clone(&engine);
        let race_id_clone = race_id.clone();
        let redl_race = tokio::spawn(async move { eng_r2.redownload_item(&race_id_clone).await });

        let deadline = Instant::now() + Duration::from_secs(2);
        while !reg2.cancel_token.load(Ordering::Acquire) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(reg2.cancel_token.load(Ordering::Acquire));

        // Concurrently delete & tombstone `race_id` while `redownload_item` is awaiting exit.
        // Because `cancel_all_tasks_for` retains unfinished handles, `remove_download` also
        // awaits `reg2`'s exit before touching files on disk.
        let eng_rem = Arc::clone(&engine);
        let race_id_rem = race_id.clone();
        let rem_task =
            tokio::spawn(async move { eng_rem.remove_download(&race_id_rem, false).await });

        let deadline = Instant::now() + Duration::from_secs(2);
        while (engine.downloads.read().contains_key(&race_id)
            || engine
                .db
                .load_downloads()
                .unwrap()
                .iter()
                .any(|d| d.id == race_id))
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!engine.downloads.read().contains_key(&race_id));
        assert!(
            race_part.exists(),
            "remove_download must await the still-running worker before unlinking .aetherpart"
        );

        // Simulate a brand-new sibling download claiming the same path right after deletion.
        let mut sibling_item = DownloadItem::new(
            "https://example.com/raced.bin".into(),
            "raced.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        sibling_item.status = DownloadStatus::Paused;
        let sibling_id = sibling_item.id.clone();
        engine.db.upsert_download(&sibling_item, true).unwrap();
        engine.downloads.write().insert(sibling_id, sibling_item);
        fs::write(&race_part, b"fresh-sibling-part").unwrap();

        drop(ActiveTaskGuard::worker(
            Arc::clone(&engine),
            race_id.clone(),
            reg2.run_id,
            reg2.exit_guard,
        ));
        assert!(rem_task.await.unwrap());
        assert!(
            !redl_race.await.unwrap(),
            "redownload_item must return false when item was deleted concurrently"
        );
        assert!(
            !engine.downloads.read().contains_key(&race_id),
            "deleted item must remain absent from memory"
        );
        assert!(
            engine
                .db
                .load_downloads()
                .unwrap()
                .into_iter()
                .all(|d| d.id != race_id),
            "redownload_item must NOT resurrect a concurrently deleted row in SQLite"
        );
        assert!(
            race_part.exists(),
            "aborted redownload_item must NOT unlink files after concurrent removal"
        );

        // 3. Direct SQLite tombstone safety (`allow_resurrect = false`): even if a row is
        //    tombstoned in SQLite, `redownload_item` must never resurrect it in the DB.
        let mut tomb_item = DownloadItem::new(
            "https://example.com/tomb.bin".into(),
            "tomb.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        tomb_item.status = DownloadStatus::Completed;
        let tomb_id = tomb_item.id.clone();
        engine.db.upsert_download(&tomb_item, true).unwrap();
        engine.downloads.write().insert(tomb_id.clone(), tomb_item);
        // Record SQLite tombstone directly.
        engine.db.delete_download(&tomb_id).unwrap();

        assert!(engine.redownload_item(&tomb_id).await);
        assert!(
            engine
                .db
                .load_downloads()
                .unwrap()
                .into_iter()
                .all(|d| d.id != tomb_id),
            "redownload_item uses allow_resurrect=false and MUST NOT resurrect tombstoned rows"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn cancel_all_tasks_for_retains_unfinished_handles_until_exit_and_guard_drop() {
        let dir = tempdir().unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        let hooks = engine.build_reconnect_hooks();
        let id = "dl-retain-handles".to_string();

        // Register both a worker task and an auxiliary task for `id`.
        let reg_worker = engine.register_worker_task(&id);
        let worker_guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            id.clone(),
            reg_worker.run_id,
            reg_worker.exit_guard,
        );
        let (aux_run_id, aux_pause, aux_cancel, _aux_cn, aux_exit_guard) =
            engine.register_auxiliary_task(&id);
        let aux_guard =
            ActiveTaskGuard::auxiliary(Arc::clone(&engine), id.clone(), aux_run_id, aux_exit_guard);

        assert!((hooks.is_transfer_running)(&id));

        // First cancel signals both tasks AND retains their unfinished handles in `active_tasks`.
        let exits1 = engine.cancel_all_tasks_for(&id);
        assert_eq!(exits1.len(), 2);
        assert!(reg_worker.cancel_token.load(Ordering::Acquire));
        assert!(reg_worker.pause_token.load(Ordering::Acquire));
        assert!(aux_cancel.load(Ordering::Acquire));
        assert!(aux_pause.load(Ordering::Acquire));
        assert!(
            (hooks.is_transfer_running)(&id),
            "is_transfer_running must remain true while cancelled tasks have not exited"
        );
        assert_eq!(
            engine.coord.lock().active_task_count(&id),
            2,
            "cancel_all_tasks_for must retain unfinished handles in active_tasks"
        );

        // Second cancel still sees both unfinished handles.
        let exits2 = engine.cancel_all_tasks_for(&id);
        assert_eq!(exits2.len(), 2);
        assert!(exits2.iter().all(|e| !e.is_done()));

        // Dropping the auxiliary guard cleans up only the auxiliary handle.
        drop(aux_guard);
        assert!((hooks.is_transfer_running)(&id));
        assert_eq!(engine.coord.lock().active_task_count(&id), 1);
        assert_eq!(engine.cancel_all_tasks_for(&id).len(), 1);

        // Dropping the worker guard removes the final handle and key from `active_tasks`.
        drop(worker_guard);
        assert!(!(hooks.is_transfer_running)(&id));
        assert_eq!(engine.coord.lock().active_task_count(&id), 0);
        assert!(engine.cancel_all_tasks_for(&id).is_empty());

        // Even if a raw ExitGuard drops without ActiveTaskGuard, `cancel_all_tasks_for` prunes it.
        let (_raw_aux_id, _raw_aux_pt, _raw_aux_ct, _raw_aux_cn, raw_aux_exit) =
            engine.register_auxiliary_task(&id);
        drop(raw_aux_exit);
        assert!(!(hooks.is_transfer_running)(&id));
        assert!(engine.cancel_all_tasks_for(&id).is_empty());
        assert_eq!(engine.coord.lock().active_task_count(&id), 0);

        let raw_reg = engine.register_worker_task(&id);
        drop(raw_reg.exit_guard);
        assert!(engine.cancel_all_tasks_for(&id).is_empty());
        assert_eq!(engine.coord.lock().active_task_count(&id), 0);
        assert!(!(hooks.is_transfer_running)(&id));

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn redownload_item_persists_parked_paused_state_and_aborts_on_timeout_and_shutdown() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.max_concurrent = 1;
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();
        let hooks = engine.build_reconnect_hooks();

        // Blocker occupying the 1 concurrent slot so any later Queued item stays Queued.
        let mut blocker = DownloadItem::new(
            "https://example.com/blocker-timeout.bin".into(),
            "blocker-timeout.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        blocker.status = DownloadStatus::Downloading;
        engine.db.upsert_download(&blocker, true).unwrap();
        engine.downloads.write().insert(blocker.id.clone(), blocker);

        // 1. Exit-wait timeout path: slow worker stays alive past timeout -> `redownload_item`
        //    must return false, persist parked `Paused` state (with cleared `torrent_gid` &
        //    `quota_reset_at == 0.0`) to SQLite, retain the unfinished handle in `active_tasks`,
        //    keep `.aetherpart` intact, and never queue a duplicate worker.
        let mut slow_item = DownloadItem::new(
            "https://example.com/slow.rar".into(),
            "slow.rar".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        slow_item.status = DownloadStatus::Extracting;
        slow_item.torrent_gid = "deadbeef0123456789abcdef0123456789abcdef".into();
        slow_item.quota_reset_at = unix_now_f64() + 600.0;
        slow_item.speed_bps = 9876.0;
        slow_item.upload_bps = 321.0;
        slow_item.eta_seconds = 45;
        let slow_id = slow_item.id.clone();
        let slow_part = part_path(&dl_dir.join("slow.rar"));
        fs::write(&slow_part, b"still-in-use-partial-bytes").unwrap();
        engine.db.upsert_download(&slow_item, true).unwrap();
        engine.downloads.write().insert(slow_id.clone(), slow_item);

        let slow_reg = engine.register_worker_task(&slow_id);
        let slow_guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            slow_id.clone(),
            slow_reg.run_id,
            slow_reg.exit_guard,
        );

        let ok = engine
            .redownload_item_with_timeout(&slow_id, Duration::from_millis(60))
            .await;
        assert!(
            !ok,
            "redownload_item must abort cleanly and return false when task exit times out"
        );
        assert!(slow_reg.cancel_token.load(Ordering::Acquire));
        assert!(slow_reg.pause_token.load(Ordering::Acquire));
        assert!(
            (hooks.is_transfer_running)(&slow_id),
            "still-running task must remain visible via is_transfer_running after timeout"
        );
        assert_eq!(
            engine.cancel_all_tasks_for(&slow_id).len(),
            1,
            "subsequent cancel_all_tasks_for must still observe the timed-out unfinished task"
        );
        assert!(
            slow_part.exists(),
            ".aetherpart must NOT be unlinked while prior worker is still running"
        );

        let mem_slow = engine.downloads.read().get(&slow_id).unwrap().clone();
        assert_eq!(mem_slow.status, DownloadStatus::Paused);
        assert!(mem_slow.torrent_gid.is_empty());
        assert_eq!(mem_slow.quota_reset_at, 0.0);
        assert_eq!(mem_slow.speed_bps, 0.0);
        assert_eq!(mem_slow.upload_bps, 0.0);
        assert_eq!(mem_slow.eta_seconds, 0);

        let db_slow = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == slow_id)
            .expect("parked item must exist in SQLite");
        assert_eq!(db_slow.status, DownloadStatus::Paused);
        assert!(db_slow.torrent_gid.is_empty());
        assert_eq!(db_slow.quota_reset_at, 0.0);
        assert_eq!(db_slow.speed_bps, 0.0);
        assert_eq!(db_slow.upload_bps, 0.0);
        assert_eq!(db_slow.eta_seconds, 0);

        // Once the slow worker finally exits, `active_tasks` clears and a retry succeeds.
        drop(slow_guard);
        assert!(!(hooks.is_transfer_running)(&slow_id));
        assert_eq!(engine.coord.lock().active_task_count(&slow_id), 0);
        assert!(engine.redownload_item(&slow_id).await);
        assert!(!slow_part.exists());
        assert_eq!(
            engine.downloads.read().get(&slow_id).unwrap().status,
            DownloadStatus::Queued
        );

        // 2. Tombstone safety while parking: parked SQLite upsert uses `allow_resurrect = false`.
        let mut tomb_park = DownloadItem::new(
            "https://example.com/tomb-park.rar".into(),
            "tomb-park.rar".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        tomb_park.status = DownloadStatus::Extracting;
        let tomb_park_id = tomb_park.id.clone();
        engine.db.upsert_download(&tomb_park, true).unwrap();
        engine
            .downloads
            .write()
            .insert(tomb_park_id.clone(), tomb_park);
        engine.db.delete_download(&tomb_park_id).unwrap();
        let tomb_reg = engine.register_worker_task(&tomb_park_id);
        let tomb_guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            tomb_park_id.clone(),
            tomb_reg.run_id,
            tomb_reg.exit_guard,
        );
        assert!(
            !engine
                .redownload_item_with_timeout(&tomb_park_id, Duration::from_millis(40))
                .await
        );
        assert!(
            engine
                .db
                .load_downloads()
                .unwrap()
                .into_iter()
                .all(|d| d.id != tomb_park_id),
            "parking persist must use allow_resurrect=false and never resurrect tombstones"
        );
        drop(tomb_guard);

        // 3. Shutdown early-return path after parking: SQLite retains parked `Paused` state,
        //    `.aetherpart` is NOT unlinked, and item is NOT queued.
        let mut sd_item = DownloadItem::new(
            "https://example.com/shutdown-park.rar".into(),
            "shutdown-park.rar".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        sd_item.status = DownloadStatus::Extracting;
        sd_item.torrent_gid = "cafebabe0123456789abcdef0123456789abcdef".into();
        sd_item.quota_reset_at = unix_now_f64() + 900.0;
        sd_item.speed_bps = 4321.0;
        sd_item.upload_bps = 123.0;
        sd_item.eta_seconds = 60;
        let sd_id = sd_item.id.clone();
        let sd_part = part_path(&dl_dir.join("shutdown-park.rar"));
        fs::write(&sd_part, b"shutdown-partial").unwrap();
        engine.db.upsert_download(&sd_item, true).unwrap();
        engine.downloads.write().insert(sd_id.clone(), sd_item);

        let sd_reg = engine.register_worker_task(&sd_id);
        let eng_sd = Arc::clone(&engine);
        let sd_id_task = sd_id.clone();
        let sd_task = tokio::spawn(async move { eng_sd.redownload_item(&sd_id_task).await });

        let deadline = Instant::now() + Duration::from_secs(2);
        while !sd_reg.cancel_token.load(Ordering::Acquire) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(sd_reg.cancel_token.load(Ordering::Acquire));

        // Flip shutting_down before the worker exits so round 1 exits early.
        engine.shutting_down.store(true, Ordering::Release);
        drop(ActiveTaskGuard::worker(
            Arc::clone(&engine),
            sd_id.clone(),
            sd_reg.run_id,
            sd_reg.exit_guard,
        ));
        assert!(
            !sd_task.await.unwrap(),
            "redownload_item must exit early when shutting_down is set"
        );
        assert!(
            sd_part.exists(),
            ".aetherpart must not be unlinked on shutdown early exit"
        );
        let db_sd = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == sd_id)
            .expect("parked shutdown item must exist in SQLite");
        assert_eq!(db_sd.status, DownloadStatus::Paused);
        assert!(db_sd.torrent_gid.is_empty());
        assert_eq!(db_sd.quota_reset_at, 0.0);
        assert_eq!(db_sd.speed_bps, 0.0);
        assert_eq!(db_sd.upload_bps, 0.0);
        assert_eq!(db_sd.eta_seconds, 0);

        // Reset flag so `engine.shutdown()` runs clean teardown.
        engine.shutting_down.store(false, Ordering::Release);
        engine.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn remove_download_and_contained_delete_never_dereference_symlinks() {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        let outside_dir = dir.path().join("outside");
        fs::create_dir_all(&save_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // Sibling victim file and directory ALSO inside `save_dir`!
        let victim_file = save_dir.join("victim.txt");
        fs::write(&victim_file, b"precious-user-file").unwrap();
        let victim_dir = save_dir.join("victim_dir");
        fs::create_dir_all(&victim_dir).unwrap();
        let victim_nested = victim_dir.join("keep.txt");
        fs::write(&victim_nested, b"precious-folder-data").unwrap();

        // Leaf symlinks inside `save_dir` pointing to sibling victims inside `save_dir`,
        // plus a broken `.aetherpart` symlink!
        let target_link = save_dir.join("symlink_dl.bin");
        std::os::unix::fs::symlink(&victim_file, &target_link).unwrap();
        let part_link = part_path(&target_link);
        std::os::unix::fs::symlink(save_dir.join("does-not-exist-target"), &part_link).unwrap();
        let ext_link = save_dir.join("symlink_ext");
        std::os::unix::fs::symlink(&victim_dir, &ext_link).unwrap();

        let mut item = DownloadItem::new(
            "https://example.com/symlink_dl.bin".into(),
            "symlink_dl.bin".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Completed;
        // Include a trailing slash to verify POSIX lstat cannot dereference the directory symlink.
        item.extracted_dir = format!("{}/", ext_link.to_string_lossy());
        let id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(id.clone(), item);

        assert!(engine.remove_download(&id, true).await);

        // All three symlinks MUST be removed (including the broken `.aetherpart` symlink)...
        assert!(
            fs::symlink_metadata(&target_link).is_err(),
            "target symlink itself must be unlinked"
        );
        assert!(
            fs::symlink_metadata(&part_link).is_err(),
            "broken .aetherpart symlink must be unlinked"
        );
        assert!(
            fs::symlink_metadata(&ext_link).is_err(),
            "extracted_dir symlink itself must be unlinked"
        );
        // ...while both sibling victims inside `save_dir` MUST remain 100% untouched!
        assert_eq!(
            fs::read(&victim_file).unwrap(),
            b"precious-user-file",
            "victim file pointed to by target symlink inside save_dir must NOT be deleted"
        );
        assert_eq!(
            fs::read(&victim_nested).unwrap(),
            b"precious-folder-data",
            "victim directory pointed to by extracted_dir symlink inside save_dir must NOT be deleted"
        );

        // Also verify `safe_delete_contained_path` on a torrent-store style sibling symlink
        // AND on an escaped parent-directory symlink!
        let canon_root = fs::canonicalize(&save_dir).unwrap();
        let real_torrent = save_dir.join("real.torrent");
        fs::write(&real_torrent, b"d4:infod4:name4:testee").unwrap();
        let link_torrent = save_dir.join("alias.torrent");
        std::os::unix::fs::symlink(&real_torrent, &link_torrent).unwrap();
        safe_delete_contained_path(&link_torrent, &canon_root, false);
        assert!(fs::symlink_metadata(&link_torrent).is_err());
        assert!(
            real_torrent.exists(),
            "real .torrent target inside store dir must NOT be deleted via leaf symlink"
        );

        let outside_victim = outside_dir.join("secret.txt");
        fs::write(&outside_victim, b"outside-secret").unwrap();
        let escape_dir_link = save_dir.join("escape_dir");
        std::os::unix::fs::symlink(&outside_dir, &escape_dir_link).unwrap();
        safe_delete_contained_path(&escape_dir_link.join("secret.txt"), &canon_root, true);
        assert!(
            outside_victim.exists(),
            "escaped parent symlink target outside canon_root must NEVER be deleted"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn remove_download_rechecks_sibling_ownership_after_await_and_preserves_sibling_files() {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        let extracted_dir = save_dir.join("shared_pack");
        fs::create_dir_all(&extracted_dir).unwrap();

        let target_file = save_dir.join("shared.zip");
        let part_file = part_path(&target_file);
        let extracted_file = extracted_dir.join("payload.txt");
        fs::write(&target_file, b"archive-bytes").unwrap();
        fs::write(&part_file, b"partial-bytes").unwrap();
        fs::write(&extracted_file, b"extracted-payload").unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let mut item_a = DownloadItem::new(
            "https://example.com/shared.zip".into(),
            "shared.zip".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        item_a.status = DownloadStatus::Downloading;
        item_a.extracted_dir = extracted_dir.to_string_lossy().into_owned();
        item_a.torrent_gid = "0123456789abcdef0123456789abcdef01234567".into();
        let id_a = item_a.id.clone();
        engine.db.upsert_download(&item_a, true).unwrap();
        engine.downloads.write().insert(id_a.clone(), item_a);

        // Register an active worker task so `remove_download` blocks at step 4 (after step 1
        // recorded `other_owns_path = false` and `other_owns_extracted = false`).
        let reg = engine.register_worker_task(&id_a);
        let task_guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            id_a.clone(),
            reg.run_id,
            reg.exit_guard,
        );

        let eng_rm = Arc::clone(&engine);
        let id_rm = id_a.clone();
        let rm_task = tokio::spawn(async move { eng_rm.remove_download(&id_rm, true).await });

        // Wait until step 1 removed `id_a` and signaled cancellation on the active task.
        let deadline = Instant::now() + Duration::from_secs(2);
        while (!reg.cancel_token.load(Ordering::Acquire)
            || engine.downloads.read().contains_key(&id_a))
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(reg.cancel_token.load(Ordering::Acquire));
        assert!(!engine.downloads.read().contains_key(&id_a));

        // While `remove_download` is awaiting task exit, a new sibling item claims both the
        // same `(save_dir, filename)` and the same `extracted_dir`.
        let mut sibling = DownloadItem::new(
            "https://mirror.example.com/shared.zip".into(),
            "shared.zip".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        sibling.status = DownloadStatus::Completed;
        sibling.extracted_dir = extracted_dir.to_string_lossy().into_owned();
        engine.db.upsert_download(&sibling, true).unwrap();
        engine.downloads.write().insert(sibling.id.clone(), sibling);

        // Release the active task so `remove_download` resumes, refreshes ownership, awaits
        // `torrents.remove`, refreshes ownership again, and skips deleting sibling-owned files.
        drop(task_guard);
        assert!(rm_task.await.unwrap());

        assert_eq!(
            fs::read(&target_file).unwrap(),
            b"archive-bytes",
            "target file claimed by concurrent sibling during remove_download await must be preserved"
        );
        assert_eq!(
            fs::read(&part_file).unwrap(),
            b"partial-bytes",
            ".aetherpart claimed by concurrent sibling during remove_download await must be preserved"
        );
        assert_eq!(
            fs::read(&extracted_file).unwrap(),
            b"extracted-payload",
            "extracted_dir claimed by concurrent sibling during remove_download await must be preserved"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn remove_download_atomically_tombstones_in_step1_preventing_stale_resurrection() {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let mut item = DownloadItem::new(
            "https://example.com/atomic.bin".into(),
            "atomic.bin".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Downloading;
        let id = item.id.clone();
        let stale_copy = item.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(id.clone(), item);

        // Hold an active task so `remove_download` pauses right after Step 1 releases
        // `downloads.write()`.
        let reg = engine.register_worker_task(&id);
        let guard =
            ActiveTaskGuard::worker(Arc::clone(&engine), id.clone(), reg.run_id, reg.exit_guard);

        let eng_rm = Arc::clone(&engine);
        let id_rm = id.clone();
        let rm_task = tokio::spawn(async move { eng_rm.remove_download(&id_rm, false).await });

        let deadline = Instant::now() + Duration::from_secs(2);
        while engine.downloads.read().contains_key(&id) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!engine.downloads.read().contains_key(&id));

        // Because `db.delete_download` executed atomically inside Step 1's `downloads.write()`,
        // a stale upsert arriving immediately after Step 1 MUST already be blocked by tombstone!
        engine.db.upsert_download(&stale_copy, false).unwrap();
        assert!(
            engine
                .db
                .load_downloads()
                .unwrap()
                .into_iter()
                .all(|d| d.id != id),
            "SQLite tombstone must already be recorded before Step 1 releases downloads.write()"
        );

        drop(guard);
        assert!(rm_task.await.unwrap());
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn quota_reconcile_and_start_all_do_not_prematurely_wake_global_cap_host_on_dual_stack() {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        engine.proxies.set_dual_stack_available(true);
        engine
            .update_settings(|s| {
                s.download_dir = save_dir.to_string_lossy().into_owned();
                s.proxy_mode = "off".into();
                s.dual_stack_failover = true;
                s.quota_auto_resume = true;
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();

        let reset_at = engine.quotas.set_cooldown(
            "gdrive",
            600.0,
            "Google Drive global download quota",
            true,
            "direct",
        );
        assert!(reset_at > unix_now_f64() + 500.0);

        let mut item = DownloadItem::new(
            "https://drive.google.com/file/d/abc123/view".into(),
            "big.bin".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Paused;
        item.host_key = "gdrive".into();
        item.quota_reset_at = reset_at;
        let id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(id.clone(), item);

        // Even with dual-stack available, global-cap host `"gdrive"` cannot fail over to IPv6/IPv4.
        assert!(
            !engine.reconcile_quota_auto_resume(),
            "reconcile_quota_auto_resume must NOT prematurely wake global-cap host on dual-stack"
        );
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().status,
            DownloadStatus::Paused
        );

        assert_eq!(
            engine.start_all(),
            0,
            "start_all must NOT prematurely wake cooling global-cap host on dual-stack"
        );
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().status,
            DownloadStatus::Paused
        );

        // `pause_item_on_quota` must also preserve the real `"direct"` cooldown rather than
        // miscomputing earliest=0 due to uncooled `direct_ipv6`/`direct_ipv4`.
        {
            let mut map = engine.downloads.write();
            let it = map.get_mut(&id).unwrap();
            it.status = DownloadStatus::Downloading;
            it.quota_reset_at = 0.0;
        }
        let reg = engine.register_worker_task(&id);
        let fallback_ts = unix_now_f64() + 10.0;
        engine.pause_item_on_quota(&id, reg.run_id, "gdrive", fallback_ts, "quota hit");
        {
            let map = engine.downloads.read();
            let it = map.get(&id).unwrap();
            assert_eq!(it.status, DownloadStatus::Paused);
            assert!(
                (it.quota_reset_at - reset_at).abs() < 1.0,
                "pause_item_on_quota must record real direct cooldown ({reset_at}), got {}",
                it.quota_reset_at
            );
        }
        drop(reg);

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn quota_reconcile_and_start_all_respect_proxy_hosts_filter_for_excluded_host() {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        engine.proxies.set_dual_stack_available(false);
        engine
            .update_settings(|s| {
                s.download_dir = save_dir.to_string_lossy().into_owned();
                s.proxy_mode = "auto_rotate".into();
                s.proxy_hosts_filter = "mega".into();
                s.dual_stack_failover = false;
                s.quota_auto_resume = true;
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();

        let added = engine
            .proxies
            .add_proxies_from_text("http://127.0.0.1:18080")
            .unwrap();
        assert_eq!(added.len(), 1);

        let reset_at = engine.quotas.set_cooldown(
            "pixeldrain",
            600.0,
            "Pixeldrain rate limit",
            true,
            "direct",
        );

        let mut pd = DownloadItem::new(
            "https://pixeldrain.com/u/test1234".into(),
            "clip.mp4".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        pd.status = DownloadStatus::Paused;
        pd.host_key = "pixeldrain".into();
        pd.quota_reset_at = reset_at;
        let pd_id = pd.id.clone();
        engine.db.upsert_download(&pd, true).unwrap();
        engine.downloads.write().insert(pd_id.clone(), pd);

        // `"pixeldrain"` is excluded by `proxy_hosts_filter = "mega"`, so the healthy proxy
        // cannot serve it -> neither reconcile nor start_all may wake it!
        assert!(
            !engine.reconcile_quota_auto_resume(),
            "reconcile_quota_auto_resume must NOT wake proxy_hosts_filter-excluded host"
        );
        assert_eq!(
            engine.downloads.read().get(&pd_id).unwrap().status,
            DownloadStatus::Paused
        );

        assert_eq!(
            engine.start_all(),
            0,
            "start_all must NOT wake proxy_hosts_filter-excluded cooling host"
        );
        assert_eq!(
            engine.downloads.read().get(&pd_id).unwrap().status,
            DownloadStatus::Paused
        );

        // Contrast: a `"mega"` item DOES match `proxy_hosts_filter = "mega"` and CAN use the
        // healthy proxy, so `reconcile_quota_auto_resume` wakes ONLY `"mega"`.
        let mega_reset =
            engine
                .quotas
                .set_cooldown("mega", 600.0, "MEGA direct quota", true, "direct");
        let mut mega = DownloadItem::new(
            "https://mega.nz/file/abcdefgh#key".into(),
            "mega.bin".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        mega.status = DownloadStatus::Paused;
        mega.host_key = "mega".into();
        mega.quota_reset_at = mega_reset;
        let mega_id = mega.id.clone();
        engine.db.upsert_download(&mega, true).unwrap();
        engine.downloads.write().insert(mega_id.clone(), mega);

        assert!(engine.reconcile_quota_auto_resume());
        assert_eq!(
            engine.downloads.read().get(&mega_id).unwrap().status,
            DownloadStatus::Queued
        );
        assert_eq!(
            engine.downloads.read().get(&pd_id).unwrap().status,
            DownloadStatus::Paused
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn quota_reconcile_and_start_all_do_not_fail_closed_debrid_bypass_or_loopback_under_always_proxy()
     {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        engine
            .update_settings(|s| {
                s.download_dir = save_dir.to_string_lossy().into_owned();
                s.max_concurrent = 1;
                s.proxy_mode = "always_proxy".into();
                s.proxy_bypass_debrid = true;
                s.debrid_provider = "realdebrid".into();
                s.debrid_api_key = "test-rd-key".into();
                s.quota_auto_resume = true;
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();
        assert!(engine.proxies.list_entries().is_empty());

        // Occupy the single concurrent slot so `start_all()` queues eligible items cleanly
        // without spawning live outbound network workers during this unit test.
        let mut slot_holder = DownloadItem::new(
            "http://127.0.0.1:1/slot_holder.bin".into(),
            "slot_holder.bin".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        slot_holder.status = DownloadStatus::Downloading;
        engine
            .downloads
            .write()
            .insert(slot_holder.id.clone(), slot_holder);

        let past = unix_now_f64() - 10.0;
        let future = unix_now_f64() + 300.0;

        // 1. Debrid-bypassed item (`quality_label == "Debrid Direct"`) with expired timer
        let mut debrid_label = DownloadItem::new(
            "https://rapidgator.net/file/123/a.bin".into(),
            "debrid_a.bin".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        debrid_label.status = DownloadStatus::Paused;
        debrid_label.quality_label = "Debrid Direct".into();
        debrid_label.quota_reset_at = past;
        let dl_debrid_label = debrid_label.id.clone();

        // 2. Debrid-bypassed item via Debrid CDN resolved URL with expired timer
        let mut debrid_cdn = DownloadItem::new(
            "https://rapidgator.net/file/456/b.bin".into(),
            "debrid_b.bin".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        debrid_cdn.resolved_url = "https://d12.download.real-debrid.com/d/XYZ/b.bin".into();
        debrid_cdn.status = DownloadStatus::Paused;
        debrid_cdn.quota_reset_at = past;
        let dl_debrid_cdn = debrid_cdn.id.clone();

        // 3. Loopback item with expired timer
        let mut loopback = DownloadItem::new(
            "http://127.0.0.1:9999/local.bin".into(),
            "local.bin".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        loopback.status = DownloadStatus::Paused;
        loopback.quota_reset_at = past;
        let dl_loopback = loopback.id.clone();

        // 4. Normal non-bypassed item under always_proxy with 0 proxies -> MUST stay fail-closed!
        let mut normal = DownloadItem::new(
            "https://mega.nz/file/normal#key".into(),
            "normal.bin".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        normal.status = DownloadStatus::Paused;
        normal.host_key = "mega".into();
        normal.quota_reset_at = future;
        let dl_normal = normal.id.clone();

        for it in [&debrid_label, &debrid_cdn, &loopback, &normal] {
            engine.db.upsert_download(it, true).unwrap();
            engine.downloads.write().insert(it.id.clone(), it.clone());
        }

        assert!(
            engine.reconcile_quota_auto_resume(),
            "reconcile_quota_auto_resume must wake bypassed Debrid and loopback items even with 0 proxies under always_proxy"
        );
        {
            let map = engine.downloads.read();
            assert_eq!(
                map.get(&dl_debrid_label).unwrap().status,
                DownloadStatus::Queued
            );
            assert_eq!(
                map.get(&dl_debrid_cdn).unwrap().status,
                DownloadStatus::Queued
            );
            assert_eq!(
                map.get(&dl_loopback).unwrap().status,
                DownloadStatus::Queued
            );
            assert_eq!(
                map.get(&dl_normal).unwrap().status,
                DownloadStatus::Paused,
                "normal non-bypassed item must stay fail-closed under always_proxy with 0 proxies"
            );
        }

        // Also verify `start_all()` wakes a Debrid-bypassed item with a stale future `quota_reset_at`
        // when `"direct"` is not cooling, while keeping the normal item fail-closed!
        {
            let mut map = engine.downloads.write();
            let it = map.get_mut(&dl_debrid_label).unwrap();
            it.status = DownloadStatus::Paused;
            it.host_key = "rapidgator".into();
            it.quota_reset_at = future;
        }
        assert_eq!(
            engine.start_all(),
            1,
            "start_all must wake only the non-cooling Debrid-bypassed item and keep the normal item fail-closed"
        );
        {
            let map = engine.downloads.read();
            assert_eq!(
                map.get(&dl_debrid_label).unwrap().status,
                DownloadStatus::Queued
            );
            assert_eq!(map.get(&dl_normal).unwrap().status, DownloadStatus::Paused);
        }

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn queue_reordering_move_up_down_and_batch_operations_work_cleanly() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        // Seed 3 paused items with equal priority=0 and ascending timestamps (display order: C, B, A)
        let mut a = DownloadItem::new(
            "https://example.com/a.bin".into(),
            "a.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        a.status = DownloadStatus::Paused;
        a.created_at = 100.0;
        let mut b = DownloadItem::new(
            "https://example.com/b.bin".into(),
            "b.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        b.status = DownloadStatus::Paused;
        b.created_at = 200.0;
        let mut c = DownloadItem::new(
            "https://example.com/c.bin".into(),
            "c.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        c.status = DownloadStatus::Paused;
        c.created_at = 300.0;
        let (id_a, id_b, id_c) = (a.id.clone(), b.id.clone(), c.id.clone());
        fs::write(dl_dir.join("a.bin"), b"A").unwrap();
        fs::write(dl_dir.join("b.bin"), b"B").unwrap();
        fs::write(dl_dir.join("c.bin"), b"C").unwrap();
        for it in [&a, &b, &c] {
            engine.db.upsert_download(it, true).unwrap();
            engine.downloads.write().insert(it.id.clone(), it.clone());
        }

        let queue_order_ids = |eng: &AetherEngine| -> Vec<String> {
            let mut items: Vec<(String, i32, f64)> = eng
                .downloads
                .read()
                .values()
                .filter(|d| matches!(d.status, DownloadStatus::Queued | DownloadStatus::Paused))
                .map(|d| (d.id.clone(), d.priority, d.created_at))
                .collect();
            items.sort_by(|a, b| {
                b.1.cmp(&a.1)
                    .then_with(|| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
                    .then_with(|| a.0.cmp(&b.0))
            });
            items.into_iter().map(|(id, _, _)| id).collect()
        };
        // FIFO queue order (priority DESC, created_at ASC, id ASC): [A, B, C]
        assert_eq!(
            queue_order_ids(&engine),
            vec![id_a.clone(), id_b.clone(), id_c.clone()]
        );

        // Top cannot move up, bottom cannot move down
        assert!(!engine.move_download_up(&id_a));
        assert!(!engine.move_download_down(&id_c));

        // Move bottom item C up by exactly 1 slot -> [A, C, B]
        assert!(engine.move_download_up(&id_c));
        assert_eq!(
            queue_order_ids(&engine),
            vec![id_a.clone(), id_c.clone(), id_b.clone()]
        );

        // Move C up once more -> [C, A, B]
        assert!(engine.move_download_up(&id_c));
        assert_eq!(
            queue_order_ids(&engine),
            vec![id_c.clone(), id_a.clone(), id_b.clone()]
        );

        // Move C down -> [A, C, B]
        assert!(engine.move_download_down(&id_c));
        assert_eq!(
            queue_order_ids(&engine),
            vec![id_a.clone(), id_c.clone(), id_b.clone()]
        );

        // Verify persisted order in SQLite matches [A, C, B]
        let db_rows = engine.db.load_downloads().unwrap();
        let prio_of = |id: &str| db_rows.iter().find(|d| d.id == id).unwrap().priority;
        assert!(prio_of(&id_a) >= prio_of(&id_c) && prio_of(&id_c) > prio_of(&id_b));

        // Batch resume (with duplicate ID) -> transitions A & B to Queued (engine has no started
        // scheduler ticker, and let's mark C Completed to verify it's skipped by pause/resume)
        {
            let mut map = engine.downloads.write();
            map.get_mut(&id_c).unwrap().status = DownloadStatus::Completed;
            map.get_mut(&id_a).unwrap().status = DownloadStatus::Failed;
            map.get_mut(&id_b).unwrap().status = DownloadStatus::Paused;
        }
        // Detach runtime handle briefly so resume_downloads leaves items Queued for batch pause check
        *engine.rt_handle.write() = None;
        // Wait: current thread IS Tokio runtime, so test batch pause directly on Queued items
        {
            let mut map = engine.downloads.write();
            map.get_mut(&id_a).unwrap().status = DownloadStatus::Queued;
            map.get_mut(&id_b).unwrap().status = DownloadStatus::Queued;
        }
        let paused_cnt = engine.pause_downloads(&[
            id_a.clone(),
            id_a.clone(),
            id_b.clone(),
            id_c.clone(),
            "missing".into(),
        ]);
        assert_eq!(
            paused_cnt, 2,
            "pause_downloads must deduplicate and skip Completed/missing"
        );
        assert_eq!(
            engine.downloads.read().get(&id_a).unwrap().status,
            DownloadStatus::Paused
        );
        assert_eq!(
            engine.downloads.read().get(&id_b).unwrap().status,
            DownloadStatus::Paused
        );
        assert_eq!(
            engine.downloads.read().get(&id_c).unwrap().status,
            DownloadStatus::Completed
        );

        // Batch remove with delete_files = true
        let removed_cnt = engine
            .remove_downloads(
                &[id_a.clone(), id_b.clone(), id_a.clone(), "missing".into()],
                true,
            )
            .await;
        assert_eq!(removed_cnt, 2);
        assert!(!engine.downloads.read().contains_key(&id_a));
        assert!(!engine.downloads.read().contains_key(&id_b));
        assert!(engine.downloads.read().contains_key(&id_c));
        assert!(!dl_dir.join("a.bin").exists());
        assert!(!dl_dir.join("b.bin").exists());
        assert!(dl_dir.join("c.bin").exists());

        engine.shutdown().await;
    }

    #[test]
    fn update_settings_serializes_concurrent_writes_and_batches_auto_extract() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // Seed queued and completed downloads
        let mut q1 = DownloadItem::new(
            "https://example.com/q1.zip".into(),
            "q1.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        q1.status = DownloadStatus::Paused;
        q1.auto_extract = true;
        let mut done1 = DownloadItem::new(
            "https://example.com/done1.zip".into(),
            "done1.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        done1.status = DownloadStatus::Completed;
        done1.auto_extract = true;
        let (qid, did) = (q1.id.clone(), done1.id.clone());
        engine.db.upsert_download(&q1, true).unwrap();
        engine.db.upsert_download(&done1, true).unwrap();
        {
            let mut map = engine.downloads.write();
            map.insert(qid.clone(), q1);
            map.insert(did.clone(), done1);
        }

        // Concurrent disjoint `update_settings` calls must NEVER lose an update in SQLite
        let mut handles = Vec::new();
        {
            let e = Arc::clone(&engine);
            handles.push(std::thread::spawn(move || {
                e.update_settings(|s| s.max_concurrent = 7).unwrap();
            }));
        }
        {
            let e = Arc::clone(&engine);
            handles.push(std::thread::spawn(move || {
                e.update_settings(|s| s.chunks_per_download = 16).unwrap();
            }));
        }
        {
            let e = Arc::clone(&engine);
            handles.push(std::thread::spawn(move || {
                e.update_settings(|s| s.delete_archive_after_extract = true)
                    .unwrap();
            }));
        }
        {
            let e = Arc::clone(&engine);
            handles.push(std::thread::spawn(move || {
                e.update_settings(|s| s.auto_extract = false).unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let mem_s = engine.get_settings();
        let db_s = engine.db.load_settings().unwrap();
        assert_eq!(mem_s.max_concurrent, 7);
        assert_eq!(db_s.max_concurrent, 7);
        assert_eq!(mem_s.chunks_per_download, 16);
        assert_eq!(db_s.chunks_per_download, 16);
        assert!(mem_s.delete_archive_after_extract);
        assert!(db_s.delete_archive_after_extract);
        assert!(!mem_s.auto_extract);
        assert!(!db_s.auto_extract);

        // Unfinished item got auto_extract=false; Completed item stayed true
        assert!(!engine.downloads.read().get(&qid).unwrap().auto_extract);
        assert!(engine.downloads.read().get(&did).unwrap().auto_extract);
        let db_dls = engine.db.load_downloads().unwrap();
        assert!(!db_dls.iter().find(|d| d.id == qid).unwrap().auto_extract);
        assert!(db_dls.iter().find(|d| d.id == did).unwrap().auto_extract);
    }

    #[tokio::test]
    async fn peak_speed_atomic_cached_disk_usage_sleep_inhibitor_and_updater_guards() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // 1. Lock-free AtomicU64 peak_speed_bps
        assert_eq!(engine.peak_speed_bps(), 0.0);
        engine.record_peak_speed_bps(12_345.5);
        engine.record_peak_speed_bps(5_000.0);
        engine.record_peak_speed_bps(f64::NAN);
        engine.record_peak_speed_bps(-100.0);
        assert_eq!(engine.peak_speed_bps(), 12_345.5);
        engine.record_peak_speed_bps(99_999.25);
        assert_eq!(engine.peak_speed_bps(), 99_999.25);
        assert_eq!(engine.snapshot().peak_speed_bps, 99_999.25);

        // 2. Cached disk_usage updates cleanly when download_dir changes
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let dl_dir_str = dl_dir.to_string_lossy().into_owned();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if engine
                .disk_usage_cache
                .lock()
                .as_ref()
                .is_some_and(|(d, _, tot, _)| d == &dl_dir_str && *tot > 0)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let snap = engine.snapshot();
        assert!(snap.disk_total_bytes > 0);

        // 3. ReconnectHooks::is_always_proxy tracks live proxy_mode changes
        let hooks = engine.build_reconnect_hooks();
        let check_ap = hooks
            .is_always_proxy
            .expect("is_always_proxy must be wired");
        assert!(!check_ap());
        engine
            .update_settings(|s| s.proxy_mode = "always_proxy".into())
            .unwrap();
        assert!(check_ap());

        // 4. Updater actions fail closed under always_proxy with empty proxy pool
        let ytdlp_err = engine.run_ytdlp_update().await.unwrap_err();
        assert!(
            ytdlp_err.to_ascii_lowercase().contains("proxy"),
            "run_ytdlp_update must fail closed under always_proxy: {ytdlp_err}"
        );
        let app_upd_err = engine
            .download_and_verify_app_update("v9.9.9", None)
            .await
            .unwrap_err();
        assert!(
            app_upd_err.to_ascii_lowercase().contains("proxy"),
            "download_and_verify_app_update must fail closed under always_proxy: {app_upd_err}"
        );

        // launch_verified_updater rejects invalid / non-installer paths
        assert!(AetherEngine::launch_verified_updater(Path::new("")).is_err());
        assert!(AetherEngine::launch_verified_updater(&dir.path().join("missing.run")).is_err());
        let txt = dir.path().join("not_an_installer.txt");
        fs::write(&txt, b"hello").unwrap();
        assert!(AetherEngine::launch_verified_updater(&txt).is_err());

        // 5. SleepInhibitor acquires on active > 0 and drops on 0 & shutdown
        assert!(engine.sleep_inhibitor.lock().is_none());
        let mut active_dl = DownloadItem::new(
            "https://example.com/active.bin".into(),
            "active.bin".into(),
            dl_dir_str,
        );
        active_dl.status = DownloadStatus::Downloading;
        let aid = active_dl.id.clone();
        engine.downloads.write().insert(aid.clone(), active_dl);
        engine.sync_sleep_inhibitor(1);
        let wait_acq = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_acq && engine.sleep_inhibitor.lock().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            engine.sleep_inhibitor.lock().is_some(),
            "sleep_inhibitor must be acquired while active_count > 0"
        );
        engine.downloads.write().get_mut(&aid).unwrap().status = DownloadStatus::Paused;
        engine.sync_sleep_inhibitor(0);
        assert!(
            engine.sleep_inhibitor.lock().is_none(),
            "sleep_inhibitor must be released when active_count returns to 0"
        );

        engine.shutdown().await;
        assert!(engine.sleep_inhibitor.lock().is_none());
    }

    #[tokio::test]
    async fn reorder_queue_preserves_completed_history_priority_and_fifo_order() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // Seed 5 old Completed history items at priority = 0
        let mut hist_ids = Vec::new();
        for idx in 0..5 {
            let mut done = DownloadItem::new(
                format!("https://example.com/old_{idx}.bin"),
                format!("old_{idx}.bin"),
                dl_dir.to_string_lossy().into_owned(),
            );
            done.status = DownloadStatus::Completed;
            done.priority = 0;
            done.created_at = 10.0 + idx as f64;
            hist_ids.push(done.id.clone());
            engine.db.upsert_download(&done, true).unwrap();
            engine.downloads.write().insert(done.id.clone(), done);
        }

        // Seed 2 queued items at priority = 0
        let mut q1 = DownloadItem::new(
            "https://example.com/q1.bin".into(),
            "q1.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        q1.status = DownloadStatus::Queued;
        q1.created_at = 100.0;
        let mut q2 = DownloadItem::new(
            "https://example.com/q2.bin".into(),
            "q2.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        q2.status = DownloadStatus::Queued;
        q2.created_at = 200.0;
        let (id1, id2) = (q1.id.clone(), q2.id.clone());
        for it in [&q1, &q2] {
            engine.db.upsert_download(it, true).unwrap();
            engine.downloads.write().insert(it.id.clone(), it.clone());
        }

        // Completed items cannot be reordered
        assert!(!engine.move_download_up(&hist_ids[0]));
        assert!(!engine.move_download_down(&hist_ids[0]));

        // Move q2 above q1
        assert!(engine.move_download_up(&id2));

        // All old Completed items MUST remain at priority = 0 (never inflated to 1..=N)
        for hid in &hist_ids {
            assert_eq!(
                engine.downloads.read().get(hid).unwrap().priority,
                0,
                "old Completed history item must remain at priority 0"
            );
        }
        // Only q2 needed a minimal bump to priority = 1 (q1 stays at priority = 0)
        assert_eq!(engine.downloads.read().get(&id2).unwrap().priority, 1);
        assert_eq!(engine.downloads.read().get(&id1).unwrap().priority, 0);

        // Moving q2 back down swaps priorities cleanly without inflating max priority
        assert!(engine.move_download_down(&id2));
        assert_eq!(engine.downloads.read().get(&id1).unwrap().priority, 1);
        assert_eq!(engine.downloads.read().get(&id2).unwrap().priority, 0);

        // A brand-new download added at priority = 0 MUST NOT sink below old Completed history
        let mut fresh = DownloadItem::new(
            "https://example.com/fresh.bin".into(),
            "fresh.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        fresh.status = DownloadStatus::Queued;
        fresh.created_at = 300.0;
        let fresh_id = fresh.id.clone();
        engine.db.upsert_download(&fresh, true).unwrap();
        engine.downloads.write().insert(fresh_id.clone(), fresh);

        let snap_ids: Vec<String> = engine
            .snapshot()
            .downloads
            .into_iter()
            .map(|d| d.id)
            .collect();
        let fresh_pos = snap_ids.iter().position(|id| id == &fresh_id).unwrap();
        for hid in &hist_ids {
            let hist_pos = snap_ids.iter().position(|id| id == hid).unwrap();
            assert!(
                fresh_pos < hist_pos,
                "new download must stay above old Completed history items (fresh={fresh_pos}, hist={hist_pos})"
            );
        }

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn swap_download_order_does_not_interleave_paused_and_queued_items() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("swap_status_scope.db")).unwrap();

        let mk = |name: &str, status: DownloadStatus, created_at: f64| {
            let mut it = DownloadItem::new(
                format!("https://example.com/{name}"),
                name.into(),
                dl_dir.to_string_lossy().into_owned(),
            );
            it.status = status;
            it.priority = 0;
            it.created_at = created_at;
            it
        };
        let q1 = mk("q1.bin", DownloadStatus::Queued, 100.0);
        let p1 = mk("p1.bin", DownloadStatus::Paused, 150.0);
        let q2 = mk("q2.bin", DownloadStatus::Queued, 200.0);
        let (id_q1, id_p1, id_q2) = (q1.id.clone(), p1.id.clone(), q2.id.clone());
        for it in [&q1, &p1, &q2] {
            engine.db.upsert_download(it, true).unwrap();
            engine.downloads.write().insert(it.id.clone(), it.clone());
        }

        // Moving Q2 up across an interleaved Paused item P1 MUST immediately swap Q2 ahead of Q1
        // in a single step and MUST NEVER inflate P1's priority!
        assert!(engine.move_download_up(&id_q2));
        {
            let map = engine.downloads.read();
            let prio_q2 = map.get(&id_q2).unwrap().priority;
            let prio_q1 = map.get(&id_q1).unwrap().priority;
            let prio_p1 = map.get(&id_p1).unwrap().priority;
            assert!(
                prio_q2 > prio_q1,
                "Q2 must immediately outrank Q1 after a single move_download_up (q2={prio_q2}, q1={prio_q1})"
            );
            assert_eq!(
                prio_p1, 0,
                "Paused item P1's priority must never be inflated by Queued reordering"
            );
        }

        // Sole Paused item P1 cannot reorder against Queued items.
        assert!(!engine.move_download_up(&id_p1));
        assert!(!engine.move_download_down(&id_p1));

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn panicking_worker_marks_item_failed_and_frees_concurrency_slot() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("panic_slot.db")).unwrap());
        let engine = AetherEngine::with_database(db).unwrap();

        let mut item = DownloadItem::new(
            "https://example.invalid/panic.bin".into(),
            "panic.bin".into(),
            dir.path().to_string_lossy().into_owned(),
        );
        item.id = "panic-item-1".into();
        item.status = DownloadStatus::Downloading;
        engine.downloads.write().insert(item.id.clone(), item);
        let reg = engine.register_worker_task("panic-item-1");

        // Spawn a worker task that intentionally panics without calling `mark_finished()`.
        let eng_clone = Arc::clone(&engine);
        let join_res = tokio::spawn(async move {
            let _guard = ActiveTaskGuard::worker(
                eng_clone,
                "panic-item-1".into(),
                reg.run_id,
                reg.exit_guard,
            );
            panic!("simulated worker panic");
        })
        .await;
        assert!(join_res.is_err(), "spawned task must panic");

        // Item MUST leave `Downloading` -> `Failed` and release its active task handle.
        let status_after = engine
            .downloads
            .read()
            .get("panic-item-1")
            .map(|d| (d.status, d.error.clone()))
            .unwrap();
        assert_eq!(status_after.0, DownloadStatus::Failed);
        assert!(status_after.1.contains("terminated unexpectedly"));
        assert!(
            !engine.has_active_worker("panic-item-1"),
            "worker slot token must be released after panic"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn update_settings_download_dir_refreshes_disk_usage_and_changes_snapshot_fingerprint() {
        let dir = tempdir().unwrap();
        let dir_a = dir.path().join("dir_a");
        let dir_b = dir.path().join("dir_b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();

        let engine = AetherEngine::open(&dir.path().join("h7_disk.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dir_a.to_string_lossy().into_owned();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        // 1. Fingerprint sensitivity check for disk_free_bytes & disk_total_bytes
        let s1 = EngineSnapshot {
            disk_free_bytes: 1000,
            disk_total_bytes: 5000,
            ..Default::default()
        };
        let mut s2 = s1.clone();
        s2.disk_free_bytes = 2000;
        let mut s3 = s1.clone();
        s3.disk_total_bytes = 6000;
        assert_ne!(
            compute_snapshot_fingerprint(&s1),
            compute_snapshot_fingerprint(&s2),
            "compute_snapshot_fingerprint must include disk_free_bytes"
        );
        assert_ne!(
            compute_snapshot_fingerprint(&s1),
            compute_snapshot_fingerprint(&s3),
            "compute_snapshot_fingerprint must include disk_total_bytes"
        );

        // 2. Changing download_dir while idle (with active subscriber and NO ticker running)
        //    must invalidate disk_usage_cache and emit DownloadsUpdated with non-zero disk stats.
        let mut ev_rx = engine.subscribe();
        engine
            .update_settings(|s| {
                s.download_dir = dir_b.to_string_lossy().into_owned();
            })
            .unwrap();

        let refreshed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match ev_rx.recv().await {
                    Ok(EngineEvent::DownloadsUpdated(snap))
                        if snap.disk_total_bytes > 0 && snap.disk_free_bytes > 0 =>
                    {
                        return Some(snap);
                    }
                    Ok(_) => {}
                    Err(_) => return None,
                }
            }
        })
        .await
        .expect("timed out waiting for disk usage refresh DownloadsUpdated event");
        assert!(
            refreshed.is_some(),
            "H7: changing download_dir while idle must emit DownloadsUpdated with refreshed disk usage"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn pause_download_and_pause_downloads_do_not_latch_pause_token_on_extracting_item() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("m9_pause_extract.db")).unwrap();

        let mut ext_item = DownloadItem::new(
            "https://example.com/archive.zip".into(),
            "archive.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        ext_item.status = DownloadStatus::Extracting;
        let ext_id = ext_item.id.clone();

        let mut queued_item = DownloadItem::new(
            "https://example.com/next.bin".into(),
            "next.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        queued_item.status = DownloadStatus::Queued;
        let queued_id = queued_item.id.clone();

        engine
            .db
            .upsert_downloads_batch(&[ext_item.clone(), queued_item.clone()], true)
            .unwrap();
        {
            let mut map = engine.downloads.write();
            map.insert(ext_id.clone(), ext_item);
            map.insert(queued_id.clone(), queued_item);
        }

        let reg = engine.register_worker_task(&ext_id);
        let mut guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            ext_id.clone(),
            reg.run_id,
            reg.exit_guard,
        );

        // Single pause_download on Extracting MUST return false and leave pause tokens unlatched!
        assert!(!engine.pause_download(&ext_id));
        assert_eq!(
            engine.downloads.read().get(&ext_id).unwrap().status,
            DownloadStatus::Extracting
        );
        assert!(
            !reg.pause_token.load(Ordering::Acquire),
            "M9: pause_download on Extracting item must NOT latch worker pause_token"
        );
        assert!(
            !engine.coord.lock().is_worker_paused(&ext_id),
            "M9: pause_tokens map entry for Extracting item must remain false"
        );

        // Batch pause_downloads containing [Extracting, Queued] pauses ONLY Queued and keeps Extracting unlatched!
        let paused_cnt = engine.pause_downloads(&[ext_id.clone(), queued_id.clone()]);
        assert_eq!(paused_cnt, 1);
        assert_eq!(
            engine.downloads.read().get(&queued_id).unwrap().status,
            DownloadStatus::Paused
        );
        assert_eq!(
            engine.downloads.read().get(&ext_id).unwrap().status,
            DownloadStatus::Extracting
        );
        assert!(
            !reg.pause_token.load(Ordering::Acquire),
            "M9: pause_downloads must NOT latch pause_token on Extracting item"
        );

        guard.mark_finished();
        drop(guard);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn lifetime_personal_records_survive_clear_completed_and_restart() {
        use crate::archives_ctrl::ExtractOutcome;

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("m10_records.db");
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        {
            let engine = AetherEngine::open(&db_path).unwrap();
            engine
                .update_settings(|s| {
                    s.download_dir = dl_dir.to_string_lossy().into_owned();
                    s.notifications = false;
                    s.auto_discover_local_proxies = false;
                })
                .unwrap();

            // Record initial peak speed (persists immediately) and a tiny <1% bump (persisted on shutdown)
            engine.record_peak_speed_bps(50_000_000.0);
            engine.record_peak_speed_bps(50_200_000.0); // +0.4% -> held in memory until next completion/shutdown

            // Complete 2 downloads via `finalize_post_extract_step`
            for (name, size) in [("first.bin", 12_345_678u64), ("second.iso", 98_765_432u64)] {
                let mut item = DownloadItem::new(
                    format!("https://example.com/{name}"),
                    name.into(),
                    dl_dir.to_string_lossy().into_owned(),
                );
                item.status = DownloadStatus::Downloading;
                item.total_bytes = size;
                item.downloaded_bytes = size;
                let id = item.id.clone();
                engine.db.upsert_download(&item, true).unwrap();
                engine.downloads.write().insert(id.clone(), item);

                let reg = engine.register_worker_task(&id);
                let mut guard = ActiveTaskGuard::worker(
                    Arc::clone(&engine),
                    id.clone(),
                    reg.run_id,
                    reg.exit_guard,
                );
                let mut out = ExtractOutcome::empty(Arc::clone(&engine.coord));
                let _ =
                    engine.finalize_post_extract_step(&id, reg.run_id, &reg.cancel_token, &mut out);
                guard.mark_finished();
                drop(guard);
            }

            // Record another sub-1% speed bump AFTER completions so shutdown flush is tested too
            engine.record_peak_speed_bps(50_400_000.0);

            let snap_before = engine.snapshot();
            assert!((snap_before.peak_speed_bps - 50_400_000.0).abs() < 1.0);
            assert_eq!(snap_before.lifetime_biggest_bytes, 98_765_432);
            assert_eq!(snap_before.lifetime_total_bytes, 12_345_678 + 98_765_432);
            assert_eq!(snap_before.lifetime_completed_count, 2);

            // Clear History MUST NOT reset lifetime personal records!
            let cleared = engine.clear_completed().unwrap();
            assert_eq!(cleared, 2);
            assert!(engine.downloads.read().is_empty());

            let snap_cleared = engine.snapshot();
            assert!((snap_cleared.peak_speed_bps - 50_400_000.0).abs() < 1.0);
            assert_eq!(snap_cleared.lifetime_biggest_bytes, 98_765_432);
            assert_eq!(snap_cleared.lifetime_total_bytes, 12_345_678 + 98_765_432);
            assert_eq!(snap_cleared.lifetime_completed_count, 2);

            engine.shutdown().await;
        }

        // Reopen fresh engine from same SQLite database -> ALL lifetime personal records survive!
        let reopened = AetherEngine::open(&db_path).unwrap();
        let snap_reopened = reopened.snapshot();
        assert!(snap_reopened.downloads.is_empty());
        assert!(
            (snap_reopened.peak_speed_bps - 50_400_000.0).abs() < 1.0,
            "peak_speed_bps must survive Clear History and restart (including sub-1% shutdown flush)"
        );
        assert_eq!(snap_reopened.lifetime_biggest_bytes, 98_765_432);
        assert_eq!(snap_reopened.lifetime_total_bytes, 12_345_678 + 98_765_432);
        assert_eq!(snap_reopened.lifetime_completed_count, 2);

        reopened.shutdown().await;
    }

    #[tokio::test]
    async fn enqueue_items_batch_persists_atomically_and_converts_torrent_b64_outside_lock() {
        use base64::Engine as _;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("h3_batch.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        let mut items = Vec::new();
        for i in 0..25 {
            let mut it = DownloadItem::new(
                format!("https://example.com/batch_{i}.bin"),
                format!("batch_{i}.bin"),
                dl_dir.to_string_lossy().into_owned(),
            );
            it.status = DownloadStatus::Paused;
            items.push(it);
        }
        // Include a `torrent-b64://` item to verify outside-lock disk materialization
        let fake_torrent = b"d8:announce19:http://127.0.0.1:9/4:infod6:lengthi10e4:name5:a.bin12:piece lengthi16384e6:pieces20:01234567890123456789ee";
        let mut tor = DownloadItem::new(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567".into(),
            "batch_tor.torrent".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        tor.engine = "torrent".into();
        tor.status = DownloadStatus::Paused;
        tor.resolved_url = format!(
            "torrent-b64://{}",
            base64::engine::general_purpose::STANDARD.encode(fake_torrent)
        );
        let tor_id = tor.id.clone();
        items.push(tor);

        let ids = engine.enqueue_items(items).unwrap();
        assert_eq!(ids.len(), 26);

        let db_rows = engine.db.load_downloads().unwrap();
        assert_eq!(db_rows.len(), 26);
        let tor_row = db_rows.iter().find(|d| d.id == tor_id).unwrap();
        assert!(
            tor_row.resolved_url.starts_with("torrent-file://"),
            "torrent-b64:// must be materialized to torrent-file:// before batch DB commit"
        );

        // Clean up the synthetic torrent file via remove_download
        assert!(engine.remove_download(&tor_id, false).await);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn move_to_top_renormalizes_when_max_priority_is_i32_max() {
        let dir = tempdir().unwrap();
        let engine = AetherEngine::open(&dir.path().join("top.db")).unwrap();

        let mut a = DownloadItem::new(
            "https://example.com/a.bin".into(),
            "a.bin".into(),
            "/tmp".into(),
        );
        a.priority = i32::MAX;
        let a_id = a.id.clone();

        let mut b = DownloadItem::new(
            "https://example.com/b.bin".into(),
            "b.bin".into(),
            "/tmp".into(),
        );
        b.priority = i32::MAX - 1;
        let b_id = b.id.clone();

        {
            let mut map = engine.downloads.write();
            map.insert(a_id.clone(), a);
            map.insert(b_id.clone(), b);
        }

        assert!(engine.move_to_top(&b_id));
        {
            let map = engine.downloads.read();
            assert_eq!(map[&b_id].priority, i32::MAX);
            assert_eq!(map[&a_id].priority, i32::MAX - 1);
        }
        engine.shutdown().await;
    }
}
