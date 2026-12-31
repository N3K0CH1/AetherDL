// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Full download worker execution across HTTP, MEGA, yt-dlp, FTP/FTPS, data-URI,
//! and BitTorrent with multi-route failover, rotating proxy circuits, reconnect
//! coordination, cookie loading, pre-intercept verdict handoff, and post-download extraction.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aether_capture::{
    PreInterceptVerdict as CapturePreInterceptVerdict, cookie_header_for_url, load_browser_cookies,
    load_capture_cookies, policy::is_slot_contention_reason,
};
use aether_core::fs_io::{ensure_disk_space, part_path, safe_unlink, win_long_fs_path};
use aether_core::models::{AppSettings, DownloadItem, DownloadStatus, RouteSpec, unix_now_f64};
use aether_core::proxy::{DUAL_STACK_DIRECT_IDS, base_proxy_id, is_debrid_cdn_url};
use aether_core::quotas::{host_key_from_url, is_ip_scoped_quota_host};
use aether_core::security::{is_loopback_url, sanitize_filename};
use aether_net::adapters::{
    FtpDownloadOptions, YtdlpOptions, download_data_uri, download_ftp, download_ytdlp,
};
use aether_net::archives::{detect_archive_file_encryption, is_extractable_archive_name};
use aether_net::http_engine::{
    EncryptionDetectedCallback, HttpDownloadOptions, MetadataCallback, MetadataUpdate,
    PreInterceptVerdict, ProgressCallback, ProgressUpdate, RefreshUrlCallback, download_http,
    wait_or_cancel,
};
use aether_net::mega::{MegaDownloadOptions, stream_mega_file};
use aether_net::{CancelToken, NetError, NetResult, QUOTA_FLUSH_BYTES};
use aether_resolvers::bencode::{
    load_torrent_b64_from_resolved, normalize_infohash_hex, parse_magnet_url, parse_torrent_bytes,
    save_torrent_bytes_to_disk,
};
use aether_resolvers::{
    ResolverContext, ResolverError, TorrentEngineKind, is_file_host, resolve_file_host,
};
use base64::Engine as _;
use parking_lot::Mutex;
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::EngineEvent;
use crate::archives_ctrl::{ExtractOutcome, PostExtractDecision, path_has_extractable_archive};
use crate::coordinator::CoordinatorState;
use crate::manager::{
    ActiveTaskGuard, AetherEngine, WorkerRegistration, clean_route_label, normalized_filename_key,
    normalized_save_dir_key, normalized_save_dir_key_cached, safe_delete_contained_path,
    unique_filename_avoiding_set,
};

/// Maximum route failover hops per worker run (proxy rotation / dual-stack / rotating circuits).
pub const MAX_ROUTE_FAILOVER_HOPS: usize = 8;
/// Maximum fresh session circuits attempted on a single rotating proxy before cooling its base ID.
pub const MAX_ROTATING_PROXY_CIRCUITS: usize = 4;
pub(super) const TORRENT_ZERO_PEER_METADATA_TIMEOUT_SECS: f64 = 300.0;

pub(super) struct TorrentInfohashGuard {
    coord: Arc<Mutex<CoordinatorState>>,
    infohash: String,
    download_id: String,
}

pub(super) struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Drop for TorrentInfohashGuard {
    fn drop(&mut self) {
        self.coord
            .lock()
            .release_torrent_infohash(&self.infohash, &self.download_id);
    }
}

pub(super) struct QuotaBatcher {
    host_key: String,
    quotas: Arc<aether_core::quotas::QuotaTracker>,
    pending_bytes: AtomicU64,
    last_flush: Mutex<Instant>,
}

impl QuotaBatcher {
    pub(super) fn new(host_key: String, quotas: Arc<aether_core::quotas::QuotaTracker>) -> Self {
        Self {
            host_key,
            quotas,
            pending_bytes: AtomicU64::new(0),
            last_flush: Mutex::new(Instant::now()),
        }
    }

    pub(super) fn record(&self, delta: u64) {
        if delta == 0 || self.host_key.is_empty() {
            return;
        }
        let total = self.pending_bytes.fetch_add(delta, Ordering::Relaxed) + delta;
        let due_time = self.last_flush.lock().elapsed() >= Duration::from_secs(5);
        if total >= QUOTA_FLUSH_BYTES || due_time {
            self.flush();
        }
    }

    pub(super) fn flush(&self) {
        if self.host_key.is_empty() {
            return;
        }
        let bytes = self.pending_bytes.swap(0, Ordering::AcqRel);
        if bytes > 0 {
            self.quotas.record_bytes(&self.host_key, bytes);
        }
        *self.last_flush.lock() = Instant::now();
    }
}

impl Drop for QuotaBatcher {
    fn drop(&mut self) {
        self.flush();
    }
}

#[derive(Clone, Debug)]
pub(crate) struct LastQuotaState {
    pub(crate) host_key: String,
    pub(crate) reset_ts: f64,
    pub(crate) reason: String,
}

pub(crate) type RotatingEarliestMap = HashMap<(String, String), (f64, f64, bool, String)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PostTransferAction {
    /// Atomically transitioned to `DownloadStatus::Extracting` (and reclaimed `worker_run_ids`
    /// if superseded by a non-cancelled Pause -> Resume); caller should proceed to
    /// `maybe_extract_completed` and `finalize_post_extract_step`.
    ProceedExtract,
    /// Atomically transitioned to `DownloadStatus::Completed` (headers stripped, DB saved,
    /// stats recorded, `DownloadsUpdated` + completion notification emitted, tokens cleaned).
    /// When `probe_encryption` is `true`, caller should run a read-only post-lock
    /// `detect_archive_file_encryption` check without mutating `status`.
    AlreadyCompleted { probe_encryption: bool },
    /// Graceful shutdown handled cleanly, or item was removed / already finalized.
    DoneSilent,
    /// Non-shutdown explicit cancellation.
    Cancelled,
}

impl AetherEngine {
    /// Execute a single download worker from start to completion, pause, cancellation, or error.
    pub(crate) async fn run_download_worker(
        self: Arc<Self>,
        download_id: String,
        reg: WorkerRegistration,
    ) {
        let WorkerRegistration {
            run_id,
            pause_token,
            cancel_token,
            pause_notify,
            cancel_notify,
            exit_guard,
            prior_exits,
        } = reg;
        let mut task_guard =
            ActiveTaskGuard::worker(Arc::clone(&self), download_id.clone(), run_id, exit_guard);

        // Wait for any prior worker or extraction for the same `download_id` to exit cleanly
        // BEFORE starting any file I/O or touching a BitTorrent GID (prevents Pause->Resume races).
        for prev in prior_exits {
            prev.wait().await;
        }

        // Load `cancel_token` BEFORE `shutting_down` so `shutdown()`'s
        // `shutting_down=true -> cancel_token=true` ordering never misclassifies shutdown as cancel.
        let cancelled_pre = cancel_token.load(Ordering::Acquire);
        let shutting_down_pre = self.shutting_down.load(Ordering::Acquire);
        let result = if shutting_down_pre {
            Err(NetError::Paused)
        } else if cancelled_pre {
            Err(NetError::Cancelled)
        } else if pause_token.load(Ordering::Acquire) {
            Err(NetError::Paused)
        } else if !self.is_current_worker(&download_id, run_id)
            || self.downloads.read().get(&download_id).is_some_and(|it| {
                matches!(
                    it.status,
                    DownloadStatus::Completed | DownloadStatus::Extracting
                )
            })
        {
            Ok(())
        } else {
            self.claim_io_owner(&download_id, run_id);
            self.run_download_worker_inner(
                &download_id,
                run_id,
                &pause_token,
                &cancel_token,
                &pause_notify,
                &cancel_notify,
            )
            .await
        };

        let mut deferred_preintercept_verdict: Option<(
            tokio::sync::oneshot::Sender<CapturePreInterceptVerdict>,
            CapturePreInterceptVerdict,
        )> = None;

        if let Err(err) = result {
            // Load `cancel_token` BEFORE `shutting_down` so `shutdown()`'s
            // `shutting_down=true -> cancel_token=true` ordering never misclassifies shutdown as cancel.
            let cancelled = cancel_token.load(Ordering::Acquire);
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            let paused = pause_token.load(Ordering::Acquire);
            let eff_err = if shutting_down {
                NetError::Paused
            } else if cancelled {
                NetError::Cancelled
            } else if paused {
                NetError::Paused
            } else {
                err
            };
            match eff_err {
                NetError::Cancelled if !self.shutting_down.load(Ordering::Acquire) => {
                    // Reject any pending pre-intercept channel AFTER task_guard drops cleanly.
                    if self.is_current_worker(&download_id, run_id)
                        || !self.downloads.read().contains_key(&download_id)
                    {
                        let pending_tx = self.preintercept_txs.lock().remove(&download_id);
                        if let Some(tx) = pending_tx {
                            deferred_preintercept_verdict = Some((
                                tx,
                                CapturePreInterceptVerdict::Rejected {
                                    reason: "Download cancelled".into(),
                                },
                            ));
                        }
                    }
                    debug!(id = %download_id, "Worker exited cleanly on cancel");
                }
                NetError::Paused | NetError::Cancelled => {
                    if self.is_current_worker(&download_id, run_id) {
                        let pending_tx = self.preintercept_txs.lock().remove(&download_id);
                        if let Some(tx) = pending_tx {
                            deferred_preintercept_verdict = Some((
                                tx,
                                CapturePreInterceptVerdict::Rejected {
                                    reason: "Download paused".into(),
                                },
                            ));
                        }
                        let torrent_gid_to_pause = {
                            let map = self.downloads.read();
                            map.get(&download_id).and_then(|it| {
                                if it.engine.eq_ignore_ascii_case("torrent")
                                    && !it.torrent_gid.is_empty()
                                {
                                    Some(it.torrent_gid.clone())
                                } else {
                                    None
                                }
                            })
                        };
                        if let Some(gid) = torrent_gid_to_pause {
                            let _ = self.torrents.pause(&gid).await;
                        }
                        self.mark_item_paused_if_current(&download_id, run_id);
                    }
                }
                other => {
                    let msg = self.redact_error(&other.to_string(), None);
                    if self.is_current_worker(&download_id, run_id) {
                        let pending_tx = self.preintercept_txs.lock().remove(&download_id);
                        let handing_off_to_browser = pending_tx.is_some();
                        self.mark_item_failed_if_current_ex(
                            &download_id,
                            run_id,
                            &msg,
                            handing_off_to_browser,
                        );
                        if let Some(tx) = pending_tx {
                            let verdict = if is_slot_contention_reason(&msg) {
                                CapturePreInterceptVerdict::SlotContention { reason: msg }
                            } else {
                                CapturePreInterceptVerdict::Rejected { reason: msg }
                            };
                            deferred_preintercept_verdict = Some((tx, verdict));
                        }
                    }
                }
            }
        } else if self.is_current_worker(&download_id, run_id)
            || !self.downloads.read().contains_key(&download_id)
        {
            // Cover `Ok(())` terminal outcomes (e.g. HTTP 429/509 quota pause via
            // `pause_item_on_quota`, or already-completed items) so Chromium's pre-intercept
            // oneshot NEVER hangs until timeout when `on_preintercept(true)` did not fire.
            let pending_tx = self.preintercept_txs.lock().remove(&download_id);
            if let Some(tx) = pending_tx {
                let verdict = {
                    let map = self.downloads.read();
                    match map.get(&download_id) {
                        Some(it)
                            if matches!(
                                it.status,
                                DownloadStatus::Completed | DownloadStatus::Extracting
                            ) =>
                        {
                            CapturePreInterceptVerdict::Claimed
                        }
                        Some(it) => {
                            let reason = if it.error.trim().is_empty() {
                                format!("Download paused before claiming stream ({:?})", it.status)
                            } else {
                                it.error.clone()
                            };
                            if is_slot_contention_reason(&reason) {
                                CapturePreInterceptVerdict::SlotContention { reason }
                            } else {
                                CapturePreInterceptVerdict::Rejected { reason }
                            }
                        }
                        None => CapturePreInterceptVerdict::Rejected {
                            reason: "Download removed".into(),
                        },
                    }
                };
                deferred_preintercept_verdict = Some((tx, verdict));
            }
        }

        // Mark normal completion BEFORE dropping guard so Drop only treats panics/aborts as abnormal.
        task_guard.mark_finished();
        // Release worker maps & exit barrier BEFORE signaling Chromium or notifying the scheduler
        drop(task_guard);
        if let Some((tx, verdict)) = deferred_preintercept_verdict {
            let _ = tx.send(verdict);
        }
        self.refresh_sleep_inhibitor();
        self.scheduler_notify.notify_one();
    }

    pub(super) async fn run_download_worker_inner(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> NetResult<()> {
        let should_stop = || {
            cancel_token.load(Ordering::Acquire)
                || pause_token.load(Ordering::Acquire)
                || self.shutting_down.load(Ordering::Acquire)
        };

        let init_item = {
            let map = self.downloads.read();
            map.get(download_id).cloned()
        }
        .ok_or(NetError::Cancelled)?;

        if matches!(
            init_item.status,
            DownloadStatus::Completed | DownloadStatus::Extracting
        ) {
            return Ok(());
        }

        let orig_url = init_item.url.clone();
        let engine = init_item.engine.to_ascii_lowercase();
        let is_captured = init_item.quality_label == "Captured" || engine == "webkit";

        let mut tried_routes: HashSet<String> = HashSet::new();
        let mut route_hops: usize = 0;
        let mut reconnect_attempts: usize = 0;
        let mut last_quota_state: Option<LastQuotaState> = None;
        let mut rotating_earliest: RotatingEarliestMap = HashMap::new();
        let final_path: Option<PathBuf>;

        loop {
            let cancelled = cancel_token.load(Ordering::Acquire);
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(NetError::Paused);
            }
            if cancelled {
                return Err(NetError::Cancelled);
            }
            if pause_token.load(Ordering::Acquire) || !self.is_current_worker(download_id, run_id) {
                return Err(NetError::Paused);
            }

            let cur_item = {
                let map = self.downloads.read();
                map.get(download_id).cloned()
            }
            .ok_or(NetError::Cancelled)?;
            let settings = self.settings.read().clone();

            // Always-Proxy fail-closed protocol blocks for direct-only engines (FTP/BitTorrent).
            // BitTorrent connects directly to external swarms/trackers regardless of where the
            // `.torrent` metadata originated, so never exempt loopback `orig_url` for `torrent`.
            if settings.proxy_mode.eq_ignore_ascii_case("always_proxy")
                && (engine == "torrent" || (engine == "ftp" && !is_loopback_url(&orig_url)))
            {
                return Err(NetError::permanent_http(
                    403,
                    format!(
                        "Always Use Proxy Pool blocks direct {} transfers to prevent real-IP leaks.",
                        if engine == "torrent" {
                            "BitTorrent"
                        } else {
                            "FTP/FTPS"
                        }
                    ),
                ));
            }

            let cur_target_url = if !cur_item.resolved_url.is_empty()
                && (cur_item.resolved_url.starts_with("http://")
                    || cur_item.resolved_url.starts_with("https://"))
            {
                cur_item.resolved_url.clone()
            } else {
                orig_url.clone()
            };
            let is_debrid =
                cur_item.quality_label == "Debrid Direct" || is_debrid_cdn_url(&cur_target_url);
            let eff_hk = if !cur_item.host_key.is_empty() {
                cur_item.host_key.clone()
            } else {
                let h1 = host_key_from_url(&cur_target_url);
                if h1.is_empty() {
                    host_key_from_url(&orig_url)
                } else {
                    h1
                }
            };

            let preferred_route = if route_hops == 0
                && is_captured
                && settings.proxy_capture_affinity
                && !cur_item.route_id.is_empty()
                && cur_item.route_id != "direct"
            {
                Some(cur_item.route_id.as_str())
            } else {
                None
            };

            let route = match self.proxies.pick_route(
                &settings,
                &self.quotas,
                &cur_target_url,
                &eff_hk,
                &cur_item.quality_label,
                &tried_routes,
                preferred_route,
            ) {
                Ok(r) => {
                    // Guard against `pick_route` falling back to an already-tried direct route
                    if tried_routes.contains(&r.route_id) {
                        if let Some(lq) = last_quota_state.take() {
                            self.pause_item_on_quota(
                                download_id,
                                run_id,
                                &lq.host_key,
                                lq.reset_ts,
                                &lq.reason,
                            );
                            return Ok(());
                        }
                        return Err(NetError::Other(
                            "No alternate untried network route is available.".into(),
                        ));
                    }
                    r
                }
                Err(no_proxy_err) => {
                    if let Some(lq) = last_quota_state.take() {
                        self.pause_item_on_quota(
                            download_id,
                            run_id,
                            &lq.host_key,
                            lq.reset_ts,
                            &lq.reason,
                        );
                        return Ok(());
                    }
                    return Err(NetError::Other(no_proxy_err.to_string()));
                }
            };

            // Stamp chosen route onto item for live UI display
            {
                let mut map = self.downloads.write();
                if !self.is_current_worker(download_id, run_id) {
                    return Err(NetError::Paused);
                }
                if let Some(it) = map.get_mut(download_id) {
                    it.route_id = route.route_id.clone();
                    it.route_label = clean_route_label(&route.route_id, &route.label);
                    if it.host_key.is_empty() && !eff_hk.is_empty() {
                        it.host_key = eff_hk.clone();
                    }
                    self.persist_download(it, false);
                }
            }
            self.emit_downloads_updated(false);

            let bytes_before = cur_item.downloaded_bytes;
            let hop_res: NetResult<Option<PathBuf>> = match engine.as_str() {
                "http" => self
                    .execute_http_hop(
                        download_id,
                        run_id,
                        &cur_item,
                        &settings,
                        &route,
                        &eff_hk,
                        is_debrid,
                        is_captured,
                        pause_token,
                        cancel_token,
                        pause_notify,
                        cancel_notify,
                    )
                    .await
                    .map(Some),
                "mega" => self
                    .execute_mega_hop(
                        download_id,
                        run_id,
                        &cur_item,
                        &settings,
                        &route,
                        pause_token,
                        cancel_token,
                        pause_notify,
                        cancel_notify,
                    )
                    .await
                    .map(Some),
                "ytdlp" => self
                    .execute_ytdlp_hop(
                        download_id,
                        run_id,
                        &cur_item,
                        &settings,
                        &route,
                        pause_token,
                        cancel_token,
                        pause_notify,
                        cancel_notify,
                    )
                    .await
                    .map(Some),
                "ftp" => self
                    .execute_ftp_hop(
                        download_id,
                        run_id,
                        &cur_item,
                        pause_token,
                        cancel_token,
                        pause_notify,
                        cancel_notify,
                    )
                    .await
                    .map(Some),
                "data" => {
                    let u = orig_url.clone();
                    let sd = PathBuf::from(&cur_item.save_dir);
                    let fnm = cur_item.filename.clone();
                    let ct = Arc::clone(cancel_token);
                    let p =
                        tokio::task::spawn_blocking(move || download_data_uri(&u, &sd, &fnm, &ct))
                            .await
                            .map_err(|e| {
                                NetError::Other(format!("data-URI task panicked: {e}"))
                            })??;
                    let sz = fs::metadata(win_long_fs_path(&p))
                        .map(|m| m.len())
                        .unwrap_or(0);
                    let fname_final = p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| cur_item.filename.clone());
                    self.commit_or_unlink_promoted_file(
                        download_id,
                        run_id,
                        cancel_token,
                        &p,
                        |it| {
                            it.filename = fname_final;
                            it.total_bytes = sz;
                            it.downloaded_bytes = sz;
                        },
                    )?;
                    Ok(Some(p))
                }
                "torrent" => {
                    self.execute_torrent_download(
                        download_id,
                        run_id,
                        &cur_item,
                        &settings,
                        pause_token,
                        cancel_token,
                        pause_notify,
                        cancel_notify,
                    )
                    .await
                }
                "webkit" => {
                    let res_low = cur_item.resolved_url.trim().to_ascii_lowercase();
                    let has_http_resolved =
                        res_low.starts_with("http://") || res_low.starts_with("https://");
                    if !has_http_resolved {
                        Err(NetError::Other(
                            "Browser capture stream cannot be resumed directly — click Verify in App to re-capture in browser."
                                .into(),
                        ))
                    } else {
                        match self
                            .execute_http_hop(
                                download_id,
                                run_id,
                                &cur_item,
                                &settings,
                                &route,
                                &eff_hk,
                                is_debrid,
                                true,
                                pause_token,
                                cancel_token,
                                pause_notify,
                                cancel_notify,
                            )
                            .await
                        {
                            Ok(path) => Ok(Some(path)),
                            Err(e @ NetError::Cancelled)
                            | Err(e @ NetError::Paused)
                            | Err(e @ NetError::QuotaCooldown { .. })
                            | Err(e @ NetError::ProxyTransport(_))
                            | Err(e @ NetError::InsufficientDiskSpace(_)) => Err(e),
                            Err(NetError::PermanentHttp { status, message }) => {
                                Err(NetError::Other(format!(
                                    "Browser capture stream could not be resumed directly (HTTP {status}: {message}) — click Verify in App to re-capture in browser."
                                )))
                            }
                            Err(NetError::HtmlResponse { status, .. }) => {
                                Err(NetError::Other(format!(
                                    "Browser capture stream expired (HTTP {status} HTML page) — click Verify in App to re-capture in browser."
                                )))
                            }
                            Err(other) => {
                                let detail = other.to_string();
                                if detail.to_ascii_lowercase().contains("browser") {
                                    Err(other)
                                } else {
                                    Err(NetError::Other(format!(
                                        "Browser capture stream cannot be resumed directly ({detail}) — click Verify in App to re-capture in browser."
                                    )))
                                }
                            }
                        }
                    }
                }
                other => Err(NetError::Other(format!(
                    "Unsupported download engine: {other}"
                ))),
            };

            match hop_res {
                Ok(out_path) => {
                    self.proxies.mark_proxy_success(&route.route_id);
                    final_path = out_path;
                    break;
                }
                Err(e @ NetError::Cancelled) | Err(e @ NetError::Paused) => {
                    return Err(e);
                }
                Err(NetError::QuotaCooldown {
                    wait_seconds,
                    exact,
                    reason,
                }) => {
                    let q_hk = if !eff_hk.is_empty() {
                        eff_hk.clone()
                    } else {
                        let derived = host_key_from_url(&orig_url);
                        if derived.is_empty() {
                            "http".into()
                        } else {
                            derived
                        }
                    };
                    let clean_reason = self.redact_error(&reason, Some(&route.password));
                    let non_ip_locked =
                        matches!(q_hk.as_str(), "mega" | "pixeldrain") || engine == "mega";
                    let (mut reset_ts, base_pid, is_rot_circuit) = self
                        .record_quota_cooldown_for_route(
                            &q_hk,
                            wait_seconds,
                            exact,
                            &clean_reason,
                            &route,
                            &mut tried_routes,
                            &mut route_hops,
                            &mut rotating_earliest,
                            &mut last_quota_state,
                        );

                    if should_stop() {
                        let cancelled = cancel_token.load(Ordering::Acquire);
                        let shutting_down = self.shutting_down.load(Ordering::Acquire);
                        return Err(if cancelled && !shutting_down {
                            NetError::Cancelled
                        } else {
                            NetError::Paused
                        });
                    }

                    let can_hop = self.finalize_quota_route_hop(
                        &settings,
                        &q_hk,
                        &orig_url,
                        &cur_item.quality_label,
                        &base_pid,
                        is_rot_circuit,
                        route_hops,
                        &mut tried_routes,
                        &rotating_earliest,
                        &mut reset_ts,
                        &mut last_quota_state,
                    );

                    if can_hop {
                        if !non_ip_locked {
                            self.prepare_item_for_route_hop(
                                download_id,
                                run_id,
                                &orig_url,
                                is_debrid,
                            );
                        }
                        info!(id = %download_id, host = %q_hk, hop = route_hops, "Quota cooldown hit; rotating to alternate route");
                        continue;
                    }

                    // All proxy/dual-stack routes exhausted -> try Safe-Gated Reconnect once if eligible
                    if reconnect_attempts < 1
                        && self.safe_reconnect_eligible(&settings, &q_hk, &orig_url)
                    {
                        reconnect_attempts += 1;
                        if self
                            .trigger_worker_reconnect(
                                download_id,
                                run_id,
                                &settings,
                                &q_hk,
                                &orig_url,
                                is_debrid,
                                non_ip_locked,
                                &mut tried_routes,
                                pause_token,
                                cancel_token,
                                pause_notify,
                                cancel_notify,
                            )
                            .await
                        {
                            last_quota_state = None;
                            continue;
                        }
                        if should_stop() {
                            let cancelled = cancel_token.load(Ordering::Acquire);
                            let shutting_down = self.shutting_down.load(Ordering::Acquire);
                            return Err(if shutting_down {
                                NetError::Paused
                            } else if cancelled {
                                NetError::Cancelled
                            } else {
                                NetError::Paused
                            });
                        }
                    }

                    self.pause_item_on_quota(download_id, run_id, &q_hk, reset_ts, &clean_reason);
                    return Ok(());
                }
                Err(NetError::MegaQuotaExceeded {
                    wait_seconds,
                    exact,
                }) => {
                    let q_hk = "mega".to_string();
                    let reason = format!(
                        "MEGA bandwidth quota exceeded (resets in {:.0}s)",
                        wait_seconds
                    );
                    let (mut reset_ts, base_pid, is_rot_circuit) = self
                        .record_quota_cooldown_for_route(
                            &q_hk,
                            wait_seconds,
                            exact,
                            &reason,
                            &route,
                            &mut tried_routes,
                            &mut route_hops,
                            &mut rotating_earliest,
                            &mut last_quota_state,
                        );

                    if should_stop() {
                        let cancelled = cancel_token.load(Ordering::Acquire);
                        let shutting_down = self.shutting_down.load(Ordering::Acquire);
                        return Err(if cancelled && !shutting_down {
                            NetError::Cancelled
                        } else {
                            NetError::Paused
                        });
                    }

                    let can_hop = self.finalize_quota_route_hop(
                        &settings,
                        &q_hk,
                        &orig_url,
                        &cur_item.quality_label,
                        &base_pid,
                        is_rot_circuit,
                        route_hops,
                        &mut tried_routes,
                        &rotating_earliest,
                        &mut reset_ts,
                        &mut last_quota_state,
                    );

                    if can_hop {
                        info!(id = %download_id, hop = route_hops, "MEGA 509 quota hit; rotating route");
                        continue;
                    }

                    if reconnect_attempts < 1
                        && self.safe_reconnect_eligible(&settings, &q_hk, &orig_url)
                    {
                        reconnect_attempts += 1;
                        if self
                            .trigger_worker_reconnect(
                                download_id,
                                run_id,
                                &settings,
                                &q_hk,
                                &orig_url,
                                is_debrid,
                                true,
                                &mut tried_routes,
                                pause_token,
                                cancel_token,
                                pause_notify,
                                cancel_notify,
                            )
                            .await
                        {
                            last_quota_state = None;
                            continue;
                        }
                        if should_stop() {
                            let cancelled = cancel_token.load(Ordering::Acquire);
                            let shutting_down = self.shutting_down.load(Ordering::Acquire);
                            return Err(if shutting_down {
                                NetError::Paused
                            } else if cancelled {
                                NetError::Cancelled
                            } else {
                                NetError::Paused
                            });
                        }
                    }

                    self.pause_item_on_quota(download_id, run_id, &q_hk, reset_ts, &reason);
                    return Ok(());
                }
                Err(NetError::ProxyTransport(ref pmsg)) => {
                    if should_stop() {
                        let cancelled = cancel_token.load(Ordering::Acquire);
                        let shutting_down = self.shutting_down.load(Ordering::Acquire);
                        return Err(if shutting_down {
                            NetError::Paused
                        } else if cancelled {
                            NetError::Cancelled
                        } else {
                            NetError::Paused
                        });
                    }
                    let clean_pmsg = self.redact_error(pmsg, Some(&route.password));
                    self.proxies
                        .mark_proxy_failure(&route.route_id, &clean_pmsg);
                    self.emit_proxies_updated();

                    let base_pid = base_proxy_id(&route.route_id).to_string();
                    tried_routes.insert(route.route_id.clone());
                    tried_routes.insert(base_pid);
                    route_hops += 1;

                    let bytes_now = self
                        .downloads
                        .read()
                        .get(download_id)
                        .map(|d| d.downloaded_bytes)
                        .unwrap_or(bytes_before);
                    let made_progress = bytes_now > bytes_before;

                    if route_hops <= MAX_ROUTE_FAILOVER_HOPS
                        && self.has_alternate_route(
                            &settings,
                            &eff_hk,
                            &orig_url,
                            &cur_item.quality_label,
                            &tried_routes,
                        )
                    {
                        if !made_progress && !is_captured && is_file_host(&orig_url) {
                            let mut map = self.downloads.write();
                            if self.is_current_worker(download_id, run_id)
                                && let Some(it) = map.get_mut(download_id)
                                && !it.resolved_url.starts_with("mega-node://")
                                && !it.resolved_url.starts_with("torrent-")
                            {
                                it.resolved_url.clear();
                                self.persist_download(it, false);
                            }
                        }
                        warn!(id = %download_id, route = %route.route_id, "Proxy transport error; hopping to next route");
                        continue;
                    }

                    if let Some(lq) = last_quota_state.take() {
                        if reconnect_attempts < 1
                            && self.safe_reconnect_eligible(&settings, &lq.host_key, &orig_url)
                        {
                            reconnect_attempts += 1;
                            let non_ip_locked =
                                matches!(lq.host_key.as_str(), "mega" | "pixeldrain")
                                    || engine == "mega";
                            if self
                                .trigger_worker_reconnect(
                                    download_id,
                                    run_id,
                                    &settings,
                                    &lq.host_key,
                                    &orig_url,
                                    is_debrid,
                                    non_ip_locked,
                                    &mut tried_routes,
                                    pause_token,
                                    cancel_token,
                                    pause_notify,
                                    cancel_notify,
                                )
                                .await
                            {
                                continue;
                            }
                            if should_stop() {
                                let cancelled = cancel_token.load(Ordering::Acquire);
                                let shutting_down = self.shutting_down.load(Ordering::Acquire);
                                return Err(if shutting_down {
                                    NetError::Paused
                                } else if cancelled {
                                    NetError::Cancelled
                                } else {
                                    NetError::Paused
                                });
                            }
                        }
                        self.pause_item_on_quota(
                            download_id,
                            run_id,
                            &lq.host_key,
                            lq.reset_ts,
                            &lq.reason,
                        );
                        return Ok(());
                    }

                    return Err(NetError::ProxyTransport(clean_pmsg));
                }
                Err(other) => {
                    return Err(other);
                }
            }
        }

        // Download phase finished!
        // Atomically transition to `Extracting` or `Completed` (and reclaim `worker_run_ids`
        // for extraction if superseded by a non-cancelled Pause -> Resume) BEFORE releasing
        // `downloads.write()` so no concurrent Pause -> Resume can drop completion or let a
        // successor worker fail with stripped headers / overwrite the promoted file.
        match self.commit_promoted_download_transition(
            download_id,
            run_id,
            cancel_token,
            cancel_notify,
            final_path.as_deref(),
        ) {
            PostTransferAction::ProceedExtract => {}
            PostTransferAction::AlreadyCompleted { probe_encryption } => {
                if probe_encryption && let Some(ref fp) = final_path {
                    self.probe_completed_archive_encryption(download_id, fp, cancel_token)
                        .await;
                }
                return Ok(());
            }
            PostTransferAction::DoneSilent => return Ok(()),
            PostTransferAction::Cancelled => return Err(NetError::Cancelled),
        }

        // Post-download auto-extraction (multi-part atomic barrier, non-fatal warnings)
        let mut extract_outcome = if let Some(ref fp) = final_path {
            match self
                .maybe_extract_completed(download_id, run_id, fp, cancel_token)
                .await
            {
                Ok(res) => res,
                Err(NetError::Paused) if self.shutting_down.load(Ordering::Acquire) => {
                    // On shutdown, `maybe_extract_completed` intentionally leaves
                    // `status='extracting'` in SQLite for startup crash-recovery.
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        } else {
            ExtractOutcome::empty(Arc::clone(&self.coord))
        };

        // Finalize Completed status in memory & SQLite atomically with `set_guard.release()`,
        // retrying first if a late `set_archive_password` submission arrived while `set_guard`
        // remained held after a password failure, or re-running extraction once if `auto_extract`
        // was enabled while `status == Downloading`.
        let mut re_ran_extract = false;
        let completed_filename = loop {
            match self.finalize_post_extract_step(
                download_id,
                run_id,
                cancel_token,
                &mut extract_outcome,
            ) {
                PostExtractDecision::Completed(fname) => break fname,
                PostExtractDecision::DoneSilent => return Ok(()),
                PostExtractDecision::Cancelled => return Err(NetError::Cancelled),
                PostExtractDecision::RunExtract => {
                    if !re_ran_extract && let Some(ref fp) = final_path {
                        re_ran_extract = true;
                        extract_outcome = match self
                            .maybe_extract_completed(download_id, run_id, fp, cancel_token)
                            .await
                        {
                            Ok(res) => res,
                            Err(NetError::Paused) if self.shutting_down.load(Ordering::Acquire) => {
                                return Ok(());
                            }
                            Err(e) => return Err(e),
                        };
                    } else {
                        extract_outcome.skipped_disabled = false;
                    }
                    continue;
                }
                PostExtractDecision::RetryPassword => {}
            }

            match self
                .retry_auto_extract_remaining(
                    download_id,
                    run_id,
                    &mut extract_outcome,
                    cancel_token,
                )
                .await
            {
                Ok(()) => {}
                Err(NetError::Paused) if self.shutting_down.load(Ordering::Acquire) => {
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        };

        self.emit_downloads_updated(true);
        self.emit_notification("Download Complete", completed_filename);
        if let Some(fname) = extract_outcome.password_prompt_filename {
            self.emit(EngineEvent::ArchivePasswordDetected {
                download_id: download_id.to_string(),
                filename: fname,
                is_completed: true,
            });
        }
        Ok(())
    }

    /// Atomically commit promoted file metadata under `self.downloads.write()`, or cleanly
    /// unlink `final_path` and return `Err(NetError::Cancelled)` if the item was cancelled
    /// (removed OR parked for redownload) in the narrow race window between disk promotion
    /// and DB update — verifying no other download owns `final_path` and enforcing save-dir
    /// containment before deleting.
    pub(super) fn commit_or_unlink_promoted_file<F>(
        &self,
        download_id: &str,
        run_id: u64,
        cancel_token: &CancelToken,
        final_path: &Path,
        update_item: F,
    ) -> NetResult<()>
    where
        F: FnOnce(&mut DownloadItem),
    {
        let mut unlink_root: Option<PathBuf> = None;
        {
            let mut map = self.downloads.write();
            let cancelled = cancel_token.load(Ordering::Acquire);
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if let Some(it) = map.get_mut(download_id)
                && self.can_commit_promoted_metadata_locked(download_id, run_id, cancel_token, it)
            {
                update_item(it);
                self.persist_download(it, false);
            } else if cancelled && !shutting_down {
                // Only unlink when the item is either removed from `map` OR still parked in a
                // non-completed state (e.g. `redownload_item` parked `Paused`/`Queued`), AND no
                // other download owns `final_path`.
                let item_non_terminal = match map.get(download_id) {
                    None => true,
                    Some(it) => {
                        it.completed_at.is_none()
                            && !matches!(
                                it.status,
                                DownloadStatus::Completed | DownloadStatus::Extracting
                            )
                    }
                };
                if item_non_terminal {
                    let final_dir = final_path.parent().unwrap_or_else(|| Path::new(""));
                    let final_dir_key = normalized_save_dir_key(final_dir);
                    let final_name_key = final_path
                        .file_name()
                        .map(|n| normalized_filename_key(&n.to_string_lossy()))
                        .unwrap_or_default();
                    let other_owns_final = !final_name_key.is_empty()
                        && map.values().any(|other| {
                            other.id != download_id
                                && normalized_save_dir_key(Path::new(&other.save_dir))
                                    == final_dir_key
                                && normalized_filename_key(&other.filename) == final_name_key
                        });
                    if !other_owns_final {
                        let root = map
                            .get(download_id)
                            .map(|it| PathBuf::from(&it.save_dir))
                            .unwrap_or_else(|| final_dir.to_path_buf());
                        unlink_root = Some(root);
                    } else {
                        return Err(NetError::Cancelled);
                    }
                }
            }
        }
        if let Some(root) = unlink_root {
            if let Ok(canon_root) = fs::canonicalize(win_long_fs_path(&root)) {
                safe_delete_contained_path(final_path, &canon_root, false);
            } else {
                warn!(
                    path = %final_path.display(),
                    root = %root.display(),
                    "Refusing unguarded unlink of promoted file because save_dir canonicalization failed"
                );
            }
            return Err(NetError::Cancelled);
        }
        Ok(())
    }

    pub(super) fn build_metadata_callback(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
    ) -> MetadataCallback {
        let eng = Arc::clone(self);
        let did = download_id.to_string();
        Arc::new(move |meta: MetadataUpdate| {
            let mut changed = false;
            let to_persist = {
                let mut map = eng.downloads.write();
                if !eng.is_io_owner(&did, run_id) {
                    return;
                }
                if let Some(it) = map.get_mut(&did) {
                    if let Some(fname) = meta.filename
                        && !fname.is_empty()
                        && it.filename != fname
                    {
                        it.filename = fname;
                        changed = true;
                    }
                    if let Some(furl) = meta.final_url
                        && !furl.is_empty()
                        && it.resolved_url != furl
                    {
                        it.resolved_url = furl;
                        changed = true;
                    }
                    if let Some(tb) = meta.total_bytes
                        && tb > 0
                        && it.total_bytes != tb
                    {
                        it.total_bytes = tb;
                        changed = true;
                    }
                    if let Some(sr) = meta.supports_range
                        && it.supports_range != sr
                    {
                        it.supports_range = sr;
                        changed = true;
                    }
                    if let Some(et) = meta.etag
                        && it.etag != et
                    {
                        it.etag = et;
                        changed = true;
                    }
                    if let Some(lm) = meta.last_modified
                        && it.last_modified != lm
                    {
                        it.last_modified = lm;
                        changed = true;
                    }
                    if changed { Some(it.clone()) } else { None }
                } else {
                    None
                }
            };
            if let Some(it) = to_persist {
                eng.persist_download(&it, false);
                eng.emit_downloads_updated(false);
            }
        })
    }

    pub(super) fn can_commit_promoted_metadata_locked(
        &self,
        download_id: &str,
        run_id: u64,
        cancel_token: &CancelToken,
        item: &DownloadItem,
    ) -> bool {
        let cancelled = cancel_token.load(Ordering::Acquire);
        let shutting_down = self.shutting_down.load(Ordering::Acquire);
        (!cancelled || shutting_down)
            && item.completed_at.is_none()
            && !matches!(
                item.status,
                DownloadStatus::Completed | DownloadStatus::Extracting
            )
            && (self.is_current_worker(download_id, run_id)
                || (self.is_io_owner(download_id, run_id)
                    && self.coord.lock().has_worker(download_id)))
    }

    /// Atomically commit post-promotion state (`Extracting` or `Completed`) under
    /// `self.downloads.write()` once the transfer engine has promoted `.aetherpart -> final_path`.
    /// Even if a non-cancelled Pause -> Resume superseded `worker_run_ids` right around file
    /// promotion, this commits completion (or reclaims `worker_run_ids` for extraction) so any
    /// queued successor exits cleanly as a no-op instead of failing with stripped headers or
    /// overwriting the finished file.
    pub(crate) fn commit_promoted_download_transition(
        &self,
        download_id: &str,
        run_id: u64,
        cancel_token: &CancelToken,
        cancel_notify: &Arc<Notify>,
        final_path: Option<&Path>,
    ) -> PostTransferAction {
        // Load `cancel_token` strictly BEFORE `shutting_down` so `shutdown()`'s
        // `shutting_down=true -> cancel_token=true` ordering never misclassifies shutdown as cancel.
        let cancelled_pre = cancel_token.load(Ordering::Acquire);
        let shutting_down_pre = self.shutting_down.load(Ordering::Acquire);
        if !shutting_down_pre && cancelled_pre {
            return PostTransferAction::Cancelled;
        }

        let has_extractable = final_path
            .map(path_has_extractable_archive)
            .unwrap_or(false);
        let is_extractable_file = final_path.is_some_and(|p| {
            fs::symlink_metadata(win_long_fs_path(p))
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                && p.file_name()
                    .is_some_and(|n| is_extractable_archive_name(&n.to_string_lossy()))
        });

        let mut delegate_shutdown = false;
        let (action, completed_record_bytes, notify_completed, emit_updated, cleanup_run_id) = {
            let mut map = self.downloads.write();
            let cancelled = cancel_token.load(Ordering::Acquire);
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            let is_current = self.is_current_worker(download_id, run_id);

            if shutting_down {
                if !is_current
                    && self.coord.lock().has_worker(download_id)
                    && let Some(it) = map.get(download_id)
                    && it.completed_at.is_none()
                    && !matches!(
                        it.status,
                        DownloadStatus::Completed | DownloadStatus::Extracting
                    )
                {
                    self.coord.lock().reclaim_worker_run_id(download_id, run_id);
                }
                delegate_shutdown = true;
                (PostTransferAction::DoneSilent, None, None, false, None)
            } else if cancelled {
                (PostTransferAction::Cancelled, None, None, false, None)
            } else if let Some(it) = map.get_mut(download_id)
                && it.completed_at.is_none()
                && !matches!(
                    it.status,
                    DownloadStatus::Completed | DownloadStatus::Extracting
                )
                && (is_current || self.coord.lock().has_worker(download_id))
            {
                it.strip_sensitive_headers();
                it.speed_bps = 0.0;
                it.upload_bps = 0.0;
                it.eta_seconds = 0;
                it.sha256.clear();
                it.error.clear();
                if it.auto_extract && has_extractable {
                    it.status = DownloadStatus::Extracting;
                    self.persist_download(it, false);
                    if !is_current {
                        // Reclaim worker run_id and cancel handles atomically so this finishing
                        // worker owns extraction cleanly while any queued successor exits as a no-op!
                        self.coord.lock().reclaim_worker_for_extract(
                            download_id,
                            run_id,
                            Arc::clone(cancel_token),
                            Some(Arc::clone(cancel_notify)),
                        );
                    }
                    (PostTransferAction::ProceedExtract, None, None, true, None)
                } else {
                    it.status = DownloadStatus::Completed;
                    it.completed_at = Some(unix_now_f64());
                    let record_bytes = Some(it.total_bytes.max(it.downloaded_bytes));
                    let probe_encryption = is_extractable_file && !it.password_protected;
                    let completed_name = it.filename.clone();
                    let cleanup_rid = {
                        let mut coord = self.coord.lock();
                        coord.set_downloaded_ready(download_id, true);
                        coord.current_worker_run_id(download_id)
                    };
                    self.persist_download(it, false);
                    (
                        PostTransferAction::AlreadyCompleted { probe_encryption },
                        record_bytes,
                        Some(completed_name),
                        true,
                        cleanup_rid,
                    )
                }
            } else {
                (PostTransferAction::DoneSilent, None, None, false, None)
            }
        };

        if delegate_shutdown {
            self.finalize_transfer_complete_on_shutdown(download_id, run_id, final_path);
            return PostTransferAction::DoneSilent;
        }
        if let Some(rid) = cleanup_run_id {
            self.cleanup_worker_tokens(download_id, rid);
        }
        if let Some(bytes) = completed_record_bytes {
            self.record_completed_transfer_stats(bytes);
        }
        if emit_updated {
            self.emit_downloads_updated(true);
        }
        if let Some(fname) = notify_completed {
            self.emit_notification("Download Complete", fname);
        }
        action
    }

    /// Read-only post-completion archive encryption probe for non-auto-extract archive files.
    /// Updates only `password_protected` (and emits `ArchivePasswordDetected`) on an already
    /// `Completed` item without ever modifying `status` or resurrecting deleted items.
    pub(crate) async fn probe_completed_archive_encryption(
        self: &Arc<Self>,
        download_id: &str,
        final_path: &Path,
        cancel_token: &CancelToken,
    ) {
        if cancel_token.load(Ordering::Acquire) || self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let Some(expected_name) = final_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
        else {
            return;
        };
        let is_plain_archive_file = fs::symlink_metadata(win_long_fs_path(final_path))
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            && is_extractable_archive_name(&expected_name);
        if !is_plain_archive_file {
            return;
        }
        let should_probe = {
            let map = self.downloads.read();
            map.get(download_id).is_some_and(|it| {
                it.status == DownloadStatus::Completed
                    && (it.filename == expected_name
                        || sanitize_filename(&it.filename) == expected_name)
                    && !it.password_protected
            })
        };
        if !should_probe {
            return;
        }

        let enc_path = final_path.to_path_buf();
        let is_enc = match self.runtime_handle() {
            Some(rt) => rt
                .spawn_blocking(move || detect_archive_file_encryption(&enc_path) == Some(true))
                .await
                .unwrap_or(false),
            None => detect_archive_file_encryption(&enc_path) == Some(true),
        };
        if !is_enc
            || cancel_token.load(Ordering::Acquire)
            || self.shutting_down.load(Ordering::Acquire)
        {
            return;
        }

        let prompt_fname = {
            let mut map = self.downloads.write();
            if let Some(it) = map.get_mut(download_id)
                && it.status == DownloadStatus::Completed
                && (it.filename == expected_name
                    || sanitize_filename(&it.filename) == expected_name)
                && !it.password_protected
            {
                it.password_protected = true;
                self.persist_download(it, false);
                Some(it.filename.clone())
            } else {
                None
            }
        };
        if let Some(fname) = prompt_fname {
            self.emit_downloads_updated(true);
            self.emit(EngineEvent::ArchivePasswordDetected {
                download_id: download_id.to_string(),
                filename: fname,
                is_completed: true,
            });
        }
    }
}

pub(crate) fn merge_and_format_cookie_header(
    mut capture_cookies: Vec<aether_capture::cookies::StoredCookie>,
    browser_cookies: Vec<aether_capture::cookies::StoredCookie>,
    target_url: &str,
) -> Option<String> {
    capture_cookies.extend(browser_cookies);
    if capture_cookies.is_empty() {
        return None;
    }
    let hdr = cookie_header_for_url(&capture_cookies, target_url);
    if hdr.is_empty() { None } else { Some(hdr) }
}

/// Ensure a path is strictly non-empty when building a path inside a directory.
#[allow(dead_code)]
pub(crate) fn safe_join_child(parent: &Path, filename: &str) -> PathBuf {
    parent.join(sanitize_filename(filename))
}

mod adapters;
mod http;
mod mega;
mod routing;
mod torrent;

#[cfg(test)]
mod tests;
