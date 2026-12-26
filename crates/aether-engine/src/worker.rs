// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Full download worker execution across HTTP, MEGA, yt-dlp, FTP/FTPS, data-URI,
//! and BitTorrent with multi-route failover, rotating proxy circuits, reconnect
//! coordination, cookie loading, pre-intercept verdict handoff, and post-download extraction.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aether_capture::{
    cookie_header_for_url, load_browser_cookies, load_capture_cookies,
    policy::is_slot_contention_reason, PreInterceptVerdict as CapturePreInterceptVerdict,
};
use aether_core::fs_io::{
    ensure_disk_space, part_path, safe_unlink, win_long_fs_path,
};
use aether_core::models::{
    unix_now_f64, AppSettings, DownloadItem, DownloadStatus, RouteSpec,
};
use aether_core::proxy::{base_proxy_id, is_debrid_cdn_url, DUAL_STACK_DIRECT_IDS};
use aether_core::quotas::{host_key_from_url, is_ip_scoped_quota_host};
use aether_core::security::{is_loopback_url, sanitize_filename};
use aether_net::adapters::{
    download_data_uri, download_ftp, download_ytdlp, FtpDownloadOptions, YtdlpOptions,
};
use aether_net::archives::{detect_archive_file_encryption, is_extractable_archive_name};
use aether_net::http_engine::{
    download_http, wait_or_cancel, EncryptionDetectedCallback, HttpDownloadOptions,
    PreInterceptVerdict, ProgressCallback, ProgressUpdate, RefreshUrlCallback,
};
use aether_net::mega::{stream_mega_file, MegaDownloadOptions};
use aether_net::{CancelToken, NetError, NetResult, QUOTA_FLUSH_BYTES};
use aether_resolvers::bencode::{
    load_torrent_b64_from_resolved, normalize_infohash_hex, parse_magnet_url, parse_torrent_bytes,
    save_torrent_bytes_to_disk,
};
use aether_resolvers::{
    is_file_host, resolve_file_host, ResolverContext, ResolverError, TorrentEngineKind,
};
use base64::Engine as _;
use parking_lot::Mutex;
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::archives_ctrl::{path_has_extractable_archive, ExtractOutcome, PostExtractDecision};
use crate::manager::{
    clean_route_label, normalized_filename_key, normalized_save_dir_key,
    normalized_save_dir_key_cached, unique_filename_avoiding_set, ActiveTaskGuard, AetherEngine,
    WorkerRegistration,
};
use crate::EngineEvent;

/// Maximum route failover hops per worker run (proxy rotation / dual-stack / rotating circuits).
pub const MAX_ROUTE_FAILOVER_HOPS: usize = 8;
/// Maximum fresh session circuits attempted on a single rotating proxy before cooling its base ID.
pub const MAX_ROTATING_PROXY_CIRCUITS: usize = 4;
const TORRENT_ZERO_PEER_METADATA_TIMEOUT_SECS: f64 = 300.0;

struct TorrentInfohashGuard {
    map: Arc<Mutex<HashMap<String, String>>>,
    infohash: String,
    download_id: String,
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Drop for TorrentInfohashGuard {
    fn drop(&mut self) {
        let mut guard = self.map.lock();
        if guard.get(&self.infohash).map(String::as_str) == Some(self.download_id.as_str()) {
            guard.remove(&self.infohash);
        }
    }
}

struct QuotaBatcher {
    host_key: String,
    quotas: Arc<aether_core::quotas::QuotaTracker>,
    pending_bytes: AtomicU64,
    last_flush: Mutex<Instant>,
}

impl QuotaBatcher {
    fn new(host_key: String, quotas: Arc<aether_core::quotas::QuotaTracker>) -> Self {
        Self {
            host_key,
            quotas,
            pending_bytes: AtomicU64::new(0),
            last_flush: Mutex::new(Instant::now()),
        }
    }

    fn record(&self, delta: u64) {
        if delta == 0 || self.host_key.is_empty() {
            return;
        }
        let total = self.pending_bytes.fetch_add(delta, Ordering::Relaxed) + delta;
        let due_time = self.last_flush.lock().elapsed() >= Duration::from_secs(5);
        if total >= QUOTA_FLUSH_BYTES || due_time {
            self.flush();
        }
    }

    fn flush(&self) {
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
                    // Reject any pending pre-intercept channel cleanly if still current or removed
                    if (self.is_current_worker(&download_id, run_id)
                        || !self.downloads.read().contains_key(&download_id))
                        && let Some(tx) = self.preintercept_txs.lock().remove(&download_id)
                    {
                        let _ = tx.send(CapturePreInterceptVerdict::Rejected {
                            reason: "Download cancelled".into(),
                        });
                    }
                    debug!(id = %download_id, "Worker exited cleanly on cancel");
                }
                NetError::Paused | NetError::Cancelled => {
                    if self.is_current_worker(&download_id, run_id) {
                        let pending_tx = self.preintercept_txs.lock().remove(&download_id);
                        if let Some(tx) = pending_tx {
                            let _ = tx.send(CapturePreInterceptVerdict::Rejected {
                                reason: "Download paused".into(),
                            });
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
                        if let Some(tx) = pending_tx {
                            let verdict = if is_slot_contention_reason(&msg) {
                                CapturePreInterceptVerdict::SlotContention {
                                    reason: msg.clone(),
                                }
                            } else {
                                CapturePreInterceptVerdict::Rejected {
                                    reason: msg.clone(),
                                }
                            };
                            let _ = tx.send(verdict);
                        }
                        self.mark_item_failed_if_current(&download_id, run_id, &msg);
                    }
                }
            }
        }

        // Mark normal completion BEFORE dropping guard so Drop only treats panics/aborts as abnormal.
        task_guard.mark_finished();
        // Release worker maps & exit barrier BEFORE notifying the scheduler
        drop(task_guard);
        self.refresh_sleep_inhibitor();
        self.scheduler_notify.notify_one();
    }

    async fn run_download_worker_inner(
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
            let is_debrid = cur_item.quality_label == "Debrid Direct"
                || is_debrid_cdn_url(&cur_target_url);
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
                "http" => {
                    self.execute_http_hop(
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
                    .map(Some)
                }
                "mega" => {
                    self.execute_mega_hop(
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
                    .map(Some)
                }
                "ytdlp" => {
                    self.execute_ytdlp_hop(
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
                    .map(Some)
                }
                "ftp" => {
                    self.execute_ftp_hop(
                        download_id,
                        run_id,
                        &cur_item,
                        pause_token,
                        cancel_token,
                        pause_notify,
                        cancel_notify,
                    )
                    .await
                    .map(Some)
                }
                "data" => {
                    let u = orig_url.clone();
                    let sd = PathBuf::from(&cur_item.save_dir);
                    let fnm = cur_item.filename.clone();
                    let ct = Arc::clone(cancel_token);
                    let p = tokio::task::spawn_blocking(move || download_data_uri(&u, &sd, &fnm, &ct))
                        .await
                        .map_err(|e| NetError::Other(format!("data-URI task panicked: {e}")))??;
                    let sz = fs::metadata(win_long_fs_path(&p)).map(|m| m.len()).unwrap_or(0);
                    let fname_final = p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| cur_item.filename.clone());
                    {
                        let mut map = self.downloads.write();
                        if let Some(it) = map.get_mut(download_id)
                            && self.can_commit_promoted_metadata_locked(
                                download_id,
                                run_id,
                                cancel_token,
                                it,
                            )
                        {
                            it.filename = fname_final;
                            it.total_bytes = sz;
                            it.downloaded_bytes = sz;
                            self.persist_download(it, false);
                        }
                    }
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
                other => Err(NetError::Other(format!("Unsupported download engine: {other}"))),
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
                            if self
                                .trigger_worker_reconnect(
                                    download_id,
                                    run_id,
                                    &settings,
                                    &lq.host_key,
                                    &orig_url,
                                    is_debrid,
                                    false,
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
                if probe_encryption
                    && let Some(ref fp) = final_path
                {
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
            ExtractOutcome::empty(Arc::clone(&self.extracting_sets))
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
                    if !re_ran_extract
                        && let Some(ref fp) = final_path
                    {
                        re_ran_extract = true;
                        extract_outcome = match self
                            .maybe_extract_completed(download_id, run_id, fp, cancel_token)
                            .await
                        {
                            Ok(res) => res,
                            Err(NetError::Paused)
                                if self.shutting_down.load(Ordering::Acquire) =>
                            {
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

    fn can_commit_promoted_metadata_locked(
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
                    && self.worker_run_ids.lock().contains_key(download_id)))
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

        let has_extractable = final_path.map(path_has_extractable_archive).unwrap_or(false);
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
                    && self.worker_run_ids.lock().contains_key(download_id)
                    && let Some(it) = map.get(download_id)
                    && it.completed_at.is_none()
                    && !matches!(
                        it.status,
                        DownloadStatus::Completed | DownloadStatus::Extracting
                    )
                {
                    self.worker_run_ids
                        .lock()
                        .insert(download_id.to_string(), run_id);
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
                && (is_current || self.worker_run_ids.lock().contains_key(download_id))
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
                        // Reclaim `worker_run_ids` and cancel handles so this finishing worker
                        // owns extraction cleanly while any queued successor exits as a no-op!
                        self.worker_run_ids
                            .lock()
                            .insert(download_id.to_string(), run_id);
                        self.workers
                            .lock()
                            .insert(download_id.to_string(), Arc::clone(cancel_token));
                        self.cancel_notifiers
                            .lock()
                            .insert(download_id.to_string(), Arc::clone(cancel_notify));
                    }
                    (PostTransferAction::ProceedExtract, None, None, true, None)
                } else {
                    it.status = DownloadStatus::Completed;
                    it.completed_at = Some(unix_now_f64());
                    let record_bytes = Some(it.total_bytes.max(it.downloaded_bytes));
                    let probe_encryption = is_extractable_file && !it.password_protected;
                    let completed_name = it.filename.clone();
                    self.downloaded_ready_ids
                        .lock()
                        .insert(download_id.to_string());
                    self.persist_download(it, false);
                    let cleanup_rid = self.worker_run_ids.lock().get(download_id).copied();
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

    // ── Per-Engine Execution Helpers ───────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    async fn execute_http_hop(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        item: &DownloadItem,
        settings: &AppSettings,
        route: &RouteSpec,
        eff_hk: &str,
        mut is_debrid: bool,
        is_captured: bool,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> NetResult<PathBuf> {
        let mut target_url = if !item.resolved_url.is_empty()
            && (item.resolved_url.starts_with("http://")
                || item.resolved_url.starts_with("https://"))
        {
            item.resolved_url.clone()
        } else {
            item.url.clone()
        };
        let initial_target_url = target_url.clone();
        let mut extra_headers = item.extra_headers.clone();
        let mut filename = item.filename.clone();
        let mut total_bytes = item.total_bytes;
        let mut supports_range = item.supports_range;
        let mut host_key = eff_hk.to_string();

        // 1. Load cookies: capture-cookies.txt fast-path for Captured items, else desktop browser
        let has_cookie_hdr = extra_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("cookie"));
        let loaded_cookie = if !has_cookie_hdr {
            self.load_cookie_header_for_url(&target_url, is_captured, settings)
                .await
        } else {
            None
        };

        // 2. Resolve unresolved filehoster / debrid links on the active route
        let needs_resolve = !is_captured
            && (item.resolved_url.is_empty()
                || (item.resolved_url == item.url && is_file_host(&item.url)));
        if needs_resolve && is_file_host(&item.url) {
            let ctx = self.build_resolver_context(
                settings,
                route,
                loaded_cookie.clone(),
                true,
            );
            match resolve_file_host(&item.url, &ctx).await {
                Ok(Some(resolved_items)) => {
                    if let Some(best) = resolved_items.iter().find(|g| g.status == "ready") {
                        if !best.resolved_url.is_empty() {
                            target_url = best.resolved_url.clone();
                        }
                        if best.size_bytes > 0 {
                            total_bytes = best.size_bytes;
                        }
                        supports_range = best.supports_range;
                        if !best.filename.is_empty()
                            && (filename.is_empty()
                                || filename == "download"
                                || (filename.starts_with("download (") && filename.ends_with(')'))
                                || filename == sanitize_filename(&item.url))
                        {
                            filename = best.filename.clone();
                        }
                        if !best.host_key.is_empty() {
                            host_key = best.host_key.clone();
                        }
                        if best.speed_tier == "debrid" || is_debrid_cdn_url(&target_url) {
                            is_debrid = true;
                        }
                        for (k, v) in &best.extra_headers {
                            extra_headers.insert(k.clone(), v.clone());
                        }
                        let mut dir_cache: HashMap<String, String> = {
                            let distinct: HashSet<String> = {
                                let map = self.downloads.read();
                                map.values().map(|d| d.save_dir.clone()).collect()
                            };
                            let mut c = HashMap::with_capacity(distinct.len() + 1);
                            for sd in distinct {
                                c.insert(sd.clone(), normalized_save_dir_key(Path::new(&sd)));
                            }
                            c
                        };
                        {
                            let mut map = self.downloads.write();
                            let save_dir_path = PathBuf::from(&item.save_dir);
                            let dir_key =
                                normalized_save_dir_key_cached(&mut dir_cache, &item.save_dir);
                            let cur_name_key = normalized_filename_key(&filename);
                            let collides_with_other = map.values().any(|other| {
                                other.id != download_id
                                    && normalized_save_dir_key_cached(
                                        &mut dir_cache,
                                        &other.save_dir,
                                    ) == dir_key
                                    && normalized_filename_key(&other.filename) == cur_name_key
                            });
                            if collides_with_other {
                                let occupied: HashSet<String> = map
                                    .values()
                                    .filter(|other| {
                                        other.id != download_id
                                            && normalized_save_dir_key_cached(
                                                &mut dir_cache,
                                                &other.save_dir,
                                            ) == dir_key
                                    })
                                    .map(|other| normalized_filename_key(&other.filename))
                                    .collect();
                                filename = unique_filename_avoiding_set(
                                    &save_dir_path,
                                    &filename,
                                    &occupied,
                                );
                            }
                            if self.is_current_worker(download_id, run_id)
                                && let Some(it) = map.get_mut(download_id)
                            {
                                it.resolved_url = target_url.clone();
                                it.filename = filename.clone();
                                it.total_bytes = total_bytes;
                                it.supports_range = supports_range;
                                it.host_key = host_key.clone();
                                if is_debrid {
                                    it.quality_label = "Debrid Direct".into();
                                }
                                it.extra_headers = extra_headers.clone();
                                self.persist_download(it, false);
                            }
                        }
                    } else if let Some(err_item) = resolved_items.first() {
                        return Err(NetError::Other(err_item.error.clone()));
                    }
                }
                Err(ResolverError::HostCooldownDetected {
                    wait_seconds,
                    message,
                    exact,
                    ..
                }) => {
                    return Err(NetError::QuotaCooldown {
                        wait_seconds: wait_seconds as f64,
                        exact,
                        reason: message,
                    });
                }
                Err(ResolverError::BlockedInternal(msg)) => {
                    return Err(NetError::permanent_http(403, msg));
                }
                Err(ResolverError::ProxyRequired(msg)) => {
                    return Err(NetError::ProxyTransport(msg));
                }
                Err(ResolverError::Other(msg)) => {
                    let clean_msg = self.redact_error(&msg, Some(&route.password));
                    debug!(id = %download_id, error = %clean_msg, "Filehoster pre-resolution fell back to direct URL");
                }
                Ok(None) => {}
            }
        }

        // Attach RFC 6265-scoped cookie if still absent after resolution.
        // If `resolve_file_host()` changed `target_url` (e.g., to a Debrid CDN, third-party
        // mirror, or HTTP downgrade), discard `loaded_cookie` and reload cookies scoped for the
        // resolved `target_url` so filehoster/`Secure` cookies never leak cross-site.
        self.attach_post_resolution_cookie(
            &mut extra_headers,
            &initial_target_url,
            &target_url,
            loaded_cookie,
            is_captured,
            settings,
        )
        .await;

        let quota_batcher = Arc::new(QuotaBatcher::new(
            host_key.clone(),
            Arc::clone(&self.quotas),
        ));
        let prev_dl_bytes = Arc::new(AtomicU64::new(item.downloaded_bytes));
        let last_db_flush = Arc::new(Mutex::new(Instant::now()));

        let on_progress: ProgressCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            let qb = Arc::clone(&quota_batcher);
            let prev = Arc::clone(&prev_dl_bytes);
            let db_flush = Arc::clone(&last_db_flush);
            Arc::new(move |upd: ProgressUpdate| {
                if upd.downloaded_bytes == 0 {
                    prev.store(0, Ordering::Relaxed);
                } else {
                    let old = prev.fetch_max(upd.downloaded_bytes, Ordering::Relaxed);
                    if upd.downloaded_bytes > old {
                        qb.record(upd.downloaded_bytes - old);
                    }
                }
                eng.last_progress_at
                    .lock()
                    .insert(did.clone(), Instant::now());
                let to_persist = {
                    let mut map = eng.downloads.write();
                    if let Some(it) = map.get_mut(&did) {
                        // Allow the active I/O owner to flush its final chunk/byte checkpoint
                        // while draining to pause even after a successor worker was queued behind
                        // its exit barrier.
                        if !eng.is_io_owner(&did, run_id) {
                            return;
                        }
                        it.downloaded_bytes = upd.downloaded_bytes;
                        if upd.total_bytes > 0 {
                            it.total_bytes = upd.total_bytes;
                        }
                        it.chunks = upd.chunks;
                        if eng.is_current_worker(&did, run_id) {
                            it.speed_bps = upd.speed_bps;
                            it.eta_seconds = upd.eta_seconds;
                        }
                        let mut lf = db_flush.lock();
                        if lf.elapsed() >= Duration::from_secs(2) {
                            *lf = Instant::now();
                            Some(it.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(it) = to_persist {
                    eng.persist_download_progress(&it);
                }
            })
        };

        let on_preintercept: Option<PreInterceptVerdict> = if is_captured {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            Some(Arc::new(move |ok: bool, reason: &str| {
                let pending_tx = eng.preintercept_txs.lock().remove(&did);
                if let Some(tx) = pending_tx {
                    let verdict = if ok {
                        CapturePreInterceptVerdict::Claimed
                    } else if is_slot_contention_reason(reason) {
                        CapturePreInterceptVerdict::SlotContention {
                            reason: reason.to_string(),
                        }
                    } else {
                        CapturePreInterceptVerdict::Rejected {
                            reason: reason.to_string(),
                        }
                    };
                    let _ = tx.send(verdict);
                }
            }))
        } else {
            None
        };

        let on_encryption_detected: EncryptionDetectedCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            Arc::new(move |fname: &str| {
                let should_emit = {
                    let mut map = eng.downloads.write();
                    if eng.is_current_worker(&did, run_id)
                        && let Some(it) = map.get_mut(&did)
                    {
                        if !it.password_protected {
                            it.password_protected = true;
                            eng.persist_download(it, false);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                if should_emit {
                    eng.emit(EngineEvent::ArchivePasswordDetected {
                        download_id: did.clone(),
                        filename: fname.to_string(),
                        is_completed: false,
                    });
                    eng.emit_downloads_updated(true);
                }
            })
        };

        let on_refresh_url: Option<RefreshUrlCallback> =
            if !is_captured && is_file_host(&item.url) {
                let eng = Arc::clone(self);
                let orig = item.url.clone();
                let route_clone = route.clone();
                let settings_clone = settings.clone();
                Some(Arc::new(move || {
                    let eng = Arc::clone(&eng);
                    let orig = orig.clone();
                    let route_clone = route_clone.clone();
                    let settings_clone = settings_clone.clone();
                    Box::pin(async move {
                        let ck = eng
                            .load_cookie_header_for_url(&orig, false, &settings_clone)
                            .await;
                        let ctx = eng.build_resolver_context(
                            &settings_clone,
                            &route_clone,
                            ck,
                            false,
                        );
                        if let Ok(Some(items)) = resolve_file_host(&orig, &ctx).await
                            && let Some(ready) = items.into_iter().find(|g| g.status == "ready")
                                && !ready.resolved_url.is_empty() {
                                    return Some((ready.resolved_url, ready.extra_headers));
                                }
                        None
                    })
                }))
            } else {
                None
            };

        // Guard against filename collisions with any OTHER tracked download in the same
        // directory BEFORE inspecting or unlinking `.aetherpart`. If another download owns
        // `(save_dir, filename)`, never unlink its `.aetherpart` — allocate a unique filename
        // avoiding both on-disk files/`.aetherpart` and all other tracked downloads, and persist it.
        // Only run the orphan-preallocated `.aetherpart` unlink when `download_id` is the sole owner.
        let mut saved_chunks = item.chunks.clone();
        let save_dir_path = PathBuf::from(&item.save_dir);
        let mut dir_cache: HashMap<String, String> = {
            let distinct: HashSet<String> = {
                let map = self.downloads.read();
                map.values().map(|d| d.save_dir.clone()).collect()
            };
            let mut c = HashMap::with_capacity(distinct.len() + 1);
            for sd in distinct {
                c.insert(sd.clone(), normalized_save_dir_key(Path::new(&sd)));
            }
            c
        };
        let dir_key = normalized_save_dir_key_cached(&mut dir_cache, &item.save_dir);
        let mut sole_owner = true;
        {
            let mut map = self.downloads.write();
            let cur_name_key = normalized_filename_key(&filename);
            let other_owns_name = map.values().any(|other| {
                other.id != download_id
                    && normalized_save_dir_key_cached(&mut dir_cache, &other.save_dir) == dir_key
                    && normalized_filename_key(&other.filename) == cur_name_key
                    && ((saved_chunks.is_empty() && item.downloaded_bytes == 0)
                        || other.status == DownloadStatus::Downloading
                        || other.downloaded_bytes > 0
                        || !other.chunks.is_empty())
            });
            if other_owns_name {
                sole_owner = false;
                let occupied: HashSet<String> = map
                    .values()
                    .filter(|other| {
                        other.id != download_id
                            && normalized_save_dir_key_cached(&mut dir_cache, &other.save_dir)
                                == dir_key
                    })
                    .map(|other| normalized_filename_key(&other.filename))
                    .collect();
                let unique_name =
                    unique_filename_avoiding_set(&save_dir_path, &filename, &occupied);
                filename = unique_name.clone();
                saved_chunks.clear();
                prev_dl_bytes.store(0, Ordering::Relaxed);
                if self.is_io_owner(download_id, run_id)
                    && let Some(it) = map.get_mut(download_id)
                {
                    it.filename = unique_name;
                    it.chunks.clear();
                    it.downloaded_bytes = 0;
                    self.persist_download(it, false);
                }
            }
        }
        if !sole_owner {
            self.emit_downloads_updated(false);
        }

        // Guard against an orphaned preallocated `.aetherpart` left on disk without saved
        // chunk state (e.g. a multi-chunk worker paused right after `fast_preallocate` before
        // any chunk flushed bytes/progress). Passing a non-empty preallocated file with empty
        // `saved_chunks` into `download_http` would be misinterpreted as a single-stream resume
        // and could promote an all-zero file as Completed!
        if sole_owner && saved_chunks.is_empty() {
            let cand_target = save_dir_path.join(sanitize_filename(&filename));
            let cand_part = part_path(&cand_target);
            if let Ok(meta) = fs::metadata(win_long_fs_path(&cand_part)) {
                let disk_len = meta.len();
                let orphan_preallocated = item.downloaded_bytes == 0
                    || (total_bytes > 0
                        && disk_len >= total_bytes
                        && item.downloaded_bytes < total_bytes);
                if orphan_preallocated {
                    let _ = safe_unlink(&cand_part);
                    prev_dl_bytes.store(0, Ordering::Relaxed);
                    if item.downloaded_bytes > 0 {
                        let mut map = self.downloads.write();
                        if self.is_io_owner(download_id, run_id)
                            && let Some(it) = map.get_mut(download_id)
                        {
                            it.downloaded_bytes = 0;
                            it.chunks.clear();
                            self.persist_download(it, false);
                        }
                    }
                    saved_chunks.clear();
                }
            }
        }

        let redirect_hop_guard: Option<aether_net::RedirectHopGuardCallback> =
            if settings.proxy_mode.eq_ignore_ascii_case("always_proxy") && route.proxy_url.is_none()
            {
                let bypass_debrid = settings.proxy_bypass_debrid;
                Some(Arc::new(move |hop: &str| {
                    if is_loopback_url(hop) || (bypass_debrid && is_debrid_cdn_url(hop)) {
                        Ok(())
                    } else {
                        Err(format!(
                            "Always Use Proxy Pool blocked unproxied redirect hop to {hop}"
                        ))
                    }
                }))
            } else {
                None
            };

        let opts = HttpDownloadOptions {
            download_id: download_id.to_string(),
            url: target_url,
            orig_url: item.url.clone(),
            save_dir: PathBuf::from(&item.save_dir),
            filename,
            extra_headers,
            route: route.clone(),
            host_key: host_key.clone(),
            desired_chunks: settings.chunks_per_download.clamp(1, 32) as usize,
            total_bytes,
            supports_range,
            saved_chunks,
            etag: item.etag.clone(),
            last_modified: item.last_modified.clone(),
            expect_file: true,
            is_debrid,
            premium_multi_chunk: settings.premium_multi_chunk,
            prefer_chrome_tls: true,
            limiter: Arc::clone(&self.limiter),
            pause_token: Arc::clone(pause_token),
            cancel_token: Arc::clone(cancel_token),
            pause_notify: Some(Arc::clone(pause_notify)),
            cancel_notify: Some(Arc::clone(cancel_notify)),
            on_progress: Some(on_progress),
            on_preintercept,
            on_encryption_detected: Some(on_encryption_detected),
            on_refresh_url,
            redirect_hop_guard,
            host_caps: None,
        };

        let outcome = match download_http(opts).await {
            Ok(out) => out,
            Err(err) => {
                // Persist latest chunk state to DB on pause so subsequent resumes have exact offsets
                let to_persist = {
                    let map = self.downloads.read();
                    if self.is_io_owner(download_id, run_id) {
                        map.get(download_id).cloned()
                    } else {
                        None
                    }
                };
                if let Some(it) = to_persist {
                    self.persist_download_progress(&it);
                }
                return Err(err);
            }
        };
        quota_batcher.flush();

        let mut orphaned_final: Option<PathBuf> = None;
        {
            let mut map = self.downloads.write();
            let cancelled = cancel_token.load(Ordering::Acquire);
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if let Some(it) = map.get_mut(download_id)
                && self.can_commit_promoted_metadata_locked(download_id, run_id, cancel_token, it)
            {
                it.filename = outcome.filename.clone();
                it.resolved_url = outcome.final_url.clone();
                it.total_bytes = outcome.total_bytes;
                it.downloaded_bytes = outcome.downloaded_bytes;
                it.supports_range = outcome.supports_range;
                it.etag = outcome.etag.clone();
                it.last_modified = outcome.last_modified.clone();
                it.chunks.clear();
                it.password_protected |= outcome.password_protected;
                self.persist_download(it, false);
            } else if cancelled && !shutting_down && !map.contains_key(download_id) {
                // Item was cancelled & removed in the microsecond window between file promotion
                // and DB recording — unlink the newly promoted file so it is not orphaned on disk.
                orphaned_final = Some(outcome.final_path.clone());
            }
        }
        if let Some(orphan) = orphaned_final {
            let _ = safe_unlink(&orphan);
            return Err(NetError::Cancelled);
        }
        Ok(outcome.final_path)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_mega_hop(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        item: &DownloadItem,
        settings: &AppSettings,
        route: &RouteSpec,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> NetResult<PathBuf> {
        let quota_batcher = Arc::new(QuotaBatcher::new(
            "mega".into(),
            Arc::clone(&self.quotas),
        ));
        let prev_dl_bytes = Arc::new(AtomicU64::new(item.downloaded_bytes));
        let last_db_flush = Arc::new(Mutex::new(Instant::now()));

        let on_progress: ProgressCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            let qb = Arc::clone(&quota_batcher);
            let prev = Arc::clone(&prev_dl_bytes);
            let db_flush = Arc::clone(&last_db_flush);
            Arc::new(move |upd: ProgressUpdate| {
                if upd.downloaded_bytes == 0 {
                    prev.store(0, Ordering::Relaxed);
                } else {
                    let old = prev.fetch_max(upd.downloaded_bytes, Ordering::Relaxed);
                    if upd.downloaded_bytes > old {
                        qb.record(upd.downloaded_bytes - old);
                    }
                }
                eng.last_progress_at
                    .lock()
                    .insert(did.clone(), Instant::now());
                let to_persist = {
                    let mut map = eng.downloads.write();
                    if let Some(it) = map.get_mut(&did) {
                        // Allow the active I/O owner to flush its final chunk/byte checkpoint
                        // while draining to pause even after a successor worker was queued behind
                        // its exit barrier.
                        if !eng.is_io_owner(&did, run_id) {
                            return;
                        }
                        it.downloaded_bytes = upd.downloaded_bytes;
                        if upd.total_bytes > 0 {
                            it.total_bytes = upd.total_bytes;
                        }
                        it.chunks = upd.chunks;
                        if eng.is_current_worker(&did, run_id) {
                            it.speed_bps = upd.speed_bps;
                            it.eta_seconds = upd.eta_seconds;
                        }
                        let mut lf = db_flush.lock();
                        if lf.elapsed() >= Duration::from_secs(2) {
                            *lf = Instant::now();
                            Some(it.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(it) = to_persist {
                    eng.persist_download_progress(&it);
                }
            })
        };

        let on_encryption_detected: EncryptionDetectedCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            Arc::new(move |fname: &str| {
                let should_emit = {
                    let mut map = eng.downloads.write();
                    if eng.is_current_worker(&did, run_id)
                        && let Some(it) = map.get_mut(&did)
                        && !it.password_protected
                    {
                        it.password_protected = true;
                        eng.persist_download(it, false);
                        true
                    } else {
                        false
                    }
                };
                if should_emit {
                    eng.emit(EngineEvent::ArchivePasswordDetected {
                        download_id: did.clone(),
                        filename: fname.to_string(),
                        is_completed: false,
                    });
                }
            })
        };

        let outcome = match stream_mega_file(MegaDownloadOptions {
            download_id: download_id.to_string(),
            url: item.url.clone(),
            resolved_url: item.resolved_url.clone(),
            save_dir: PathBuf::from(&item.save_dir),
            filename: item.filename.clone(),
            expected_size: item.total_bytes,
            max_chunks: settings.chunks_per_download.clamp(1, 6) as usize,
            route: route.clone(),
            limiter: Arc::clone(&self.limiter),
            pause_token: Arc::clone(pause_token),
            cancel_token: Arc::clone(cancel_token),
            pause_notify: Some(Arc::clone(pause_notify)),
            cancel_notify: Some(Arc::clone(cancel_notify)),
            on_progress: Some(on_progress),
            on_encryption_detected: Some(on_encryption_detected),
            api_url_override: None,
            persisted_downloaded_bytes: Some(item.downloaded_bytes),
        })
        .await
        {
            Ok(out) => out,
            Err(err) => {
                quota_batcher.flush();
                let to_persist = {
                    let map = self.downloads.read();
                    if self.is_io_owner(download_id, run_id) {
                        map.get(download_id).cloned()
                    } else {
                        None
                    }
                };
                if let Some(it) = to_persist {
                    self.persist_download_progress(&it);
                }
                return Err(err);
            }
        };
        quota_batcher.flush();

        {
            let mut map = self.downloads.write();
            if let Some(it) = map.get_mut(download_id)
                && self.can_commit_promoted_metadata_locked(download_id, run_id, cancel_token, it)
            {
                it.filename = outcome.filename.clone();
                it.total_bytes = outcome.total_bytes;
                it.downloaded_bytes = outcome.downloaded_bytes;
                it.chunks.clear();
                it.password_protected |= outcome.password_protected;
                self.persist_download(it, false);
            }
        }
        Ok(outcome.final_path)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_ytdlp_hop(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        item: &DownloadItem,
        settings: &AppSettings,
        route: &RouteSpec,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> NetResult<PathBuf> {
        let last_db_flush = Arc::new(Mutex::new(Instant::now()));
        let on_progress: ProgressCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            let db_flush = Arc::clone(&last_db_flush);
            Arc::new(move |upd: ProgressUpdate| {
                eng.last_progress_at
                    .lock()
                    .insert(did.clone(), Instant::now());
                let to_persist = {
                    let mut map = eng.downloads.write();
                    if let Some(it) = map.get_mut(&did) {
                        if !eng.is_current_worker(&did, run_id) {
                            return;
                        }
                        it.downloaded_bytes = upd.downloaded_bytes;
                        if upd.total_bytes > 0 {
                            it.total_bytes = upd.total_bytes;
                        }
                        it.speed_bps = upd.speed_bps;
                        it.eta_seconds = upd.eta_seconds;
                        let mut lf = db_flush.lock();
                        if lf.elapsed() >= Duration::from_secs(2) {
                            *lf = Instant::now();
                            Some(it.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(it) = to_persist {
                    eng.persist_download_progress(&it);
                }
            })
        };

        let out_path = match download_ytdlp(YtdlpOptions {
            url: item.url.clone(),
            save_dir: PathBuf::from(&item.save_dir),
            filename: item.filename.clone(),
            format_id: item.format_id.clone(),
            ydl_format_spec: item.ydl_format_spec.clone(),
            container: item.container.clone(),
            codec: item.codec.clone(),
            is_live: item.is_live,
            live_from_start: item.live_from_start,
            cookies_browser: settings.cookies_browser.clone(),
            cookies_file: settings.cookies_file.clone(),
            route: route.clone(),
            chunks_per_download: settings.chunks_per_download,
            speed_limit_kbps: settings.speed_limit_kbps,
            known_total_bytes: item.total_bytes,
            pause_token: Arc::clone(pause_token),
            cancel_token: Arc::clone(cancel_token),
            pause_notify: Some(Arc::clone(pause_notify)),
            cancel_notify: Some(Arc::clone(cancel_notify)),
            on_progress: Some(on_progress),
            ytdlp_bin_override: None,
        })
        .await
        {
            Ok(p) => p,
            Err(err) => {
                let to_persist = {
                    let map = self.downloads.read();
                    if self.is_io_owner(download_id, run_id) {
                        map.get(download_id).cloned()
                    } else {
                        None
                    }
                };
                if let Some(it) = to_persist {
                    self.persist_download_progress(&it);
                }
                return Err(err);
            }
        };

        let final_sz = fs::metadata(win_long_fs_path(&out_path))
            .map(|m| m.len())
            .unwrap_or(item.downloaded_bytes);
        let final_name = out_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| item.filename.clone());
        {
            let mut map = self.downloads.write();
            if let Some(it) = map.get_mut(download_id)
                && self.can_commit_promoted_metadata_locked(download_id, run_id, cancel_token, it)
            {
                it.filename = final_name;
                it.total_bytes = final_sz.max(it.total_bytes);
                it.downloaded_bytes = final_sz;
                self.persist_download(it, false);
            }
        }
        Ok(out_path)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_ftp_hop(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        item: &DownloadItem,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> NetResult<PathBuf> {
        let last_db_flush = Arc::new(Mutex::new(Instant::now()));
        let on_progress: ProgressCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            let db_flush = Arc::clone(&last_db_flush);
            Arc::new(move |upd: ProgressUpdate| {
                eng.last_progress_at
                    .lock()
                    .insert(did.clone(), Instant::now());
                let to_persist = {
                    let mut map = eng.downloads.write();
                    if let Some(it) = map.get_mut(&did) {
                        if !eng.is_current_worker(&did, run_id) {
                            return;
                        }
                        it.downloaded_bytes = upd.downloaded_bytes;
                        if upd.total_bytes > 0 {
                            it.total_bytes = upd.total_bytes;
                        }
                        it.speed_bps = upd.speed_bps;
                        it.eta_seconds = upd.eta_seconds;
                        let mut lf = db_flush.lock();
                        if lf.elapsed() >= Duration::from_secs(2) {
                            *lf = Instant::now();
                            Some(it.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(it) = to_persist {
                    eng.persist_download_progress(&it);
                }
            })
        };

        let on_encryption_detected: EncryptionDetectedCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            Arc::new(move |fname: &str| {
                let should_emit = {
                    let mut map = eng.downloads.write();
                    if eng.is_current_worker(&did, run_id)
                        && let Some(it) = map.get_mut(&did)
                        && !it.password_protected
                    {
                        it.password_protected = true;
                        eng.persist_download(it, false);
                        true
                    } else {
                        false
                    }
                };
                if should_emit {
                    eng.emit(EngineEvent::ArchivePasswordDetected {
                        download_id: did.clone(),
                        filename: fname.to_string(),
                        is_completed: false,
                    });
                }
            })
        };

        let outcome = match download_ftp(FtpDownloadOptions {
            url: item.url.clone(),
            save_dir: PathBuf::from(&item.save_dir),
            filename: item.filename.clone(),
            persisted_downloaded_bytes: item.downloaded_bytes,
            limiter: Arc::clone(&self.limiter),
            pause_token: Arc::clone(pause_token),
            cancel_token: Arc::clone(cancel_token),
            pause_notify: Some(Arc::clone(pause_notify)),
            cancel_notify: Some(Arc::clone(cancel_notify)),
            on_progress: Some(on_progress),
            on_encryption_detected: Some(on_encryption_detected),
        })
        .await
        {
            Ok(out) => out,
            Err(err) => {
                let to_persist = {
                    let map = self.downloads.read();
                    if self.is_io_owner(download_id, run_id) {
                        map.get(download_id).cloned()
                    } else {
                        None
                    }
                };
                if let Some(it) = to_persist {
                    self.persist_download_progress(&it);
                }
                return Err(err);
            }
        };

        {
            let mut map = self.downloads.write();
            if let Some(it) = map.get_mut(download_id)
                && self.can_commit_promoted_metadata_locked(download_id, run_id, cancel_token, it)
            {
                it.filename = outcome.filename.clone();
                it.total_bytes = outcome.total_bytes;
                it.downloaded_bytes = outcome.downloaded_bytes;
                it.password_protected |= outcome.password_protected;
                self.persist_download(it, false);
            }
        }
        Ok(outcome.final_path)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_torrent_download(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        item: &DownloadItem,
        settings: &AppSettings,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> NetResult<Option<PathBuf>> {
        // Fail-closed check for `torrent_require_encryption` BEFORE touching disk or resuming
        // any previously started unencrypted `Native` GID — surfaces the clear actionable error
        // directly on the `DownloadItem` without pointless retries.
        let effective_kind = TorrentEngineKind::resolve_effective_kind(
            &settings.torrent_engine,
            settings.torrent_require_encryption,
        )
        .map_err(NetError::Other)?;

        let save_dir = PathBuf::from(&item.save_dir);
        fs::create_dir_all(win_long_fs_path(&save_dir))
            .map_err(|e| NetError::Other(format!("Failed creating torrent save dir: {e}")))?;

        // Extract raw torrent bytes if present (and normalize torrent-b64:// -> torrent-file://)
        let mut raw_torrent_bytes: Option<Vec<u8>> = None;
        let mut my_infohash: Option<String> = None;

        if let Some(b64) = load_torrent_b64_from_resolved(&item.resolved_url) {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| NetError::Other(format!("Corrupt .torrent base64 metadata: {e}")))?;
            if let Ok(meta) = parse_torrent_bytes(&raw) {
                my_infohash = normalize_infohash_hex(&meta.info_hash);
            }
            if item.resolved_url.starts_with("torrent-b64://")
                && let Ok(tf) = save_torrent_bytes_to_disk(
                    &raw,
                    my_infohash.as_deref().unwrap_or(""),
                    false,
                )
            {
                let mut map = self.downloads.write();
                if self.is_current_worker(download_id, run_id)
                    && let Some(it) = map.get_mut(download_id)
                {
                    it.resolved_url = tf;
                    self.persist_download(it, false);
                }
            }
            raw_torrent_bytes = Some(raw);
        } else if item.resolved_url.starts_with("torrent-file://") {
            return Err(NetError::Other(
                "Cached .torrent metadata file is missing from disk — please re-add the .torrent file."
                    .into(),
            ));
        } else if item.url.to_ascii_lowercase().starts_with("magnet:") {
            let meta = parse_magnet_url(&item.url);
            my_infohash = normalize_infohash_hex(&meta.info_hash);
        }

        // Atomically reserve infohash BEFORE launching the torrent backend to eliminate
        // TOCTOU duplicate concurrent additions of the same infohash.
        let _infohash_guard: Option<TorrentInfohashGuard> = if let Some(ref ih) = my_infohash {
            let ih_key = ih.to_ascii_lowercase();
            let dup_in_downloads = {
                let map = self.downloads.read();
                map.values().any(|other| {
                    other.id != download_id
                        && other.engine == "torrent"
                        && matches!(
                            other.status,
                            DownloadStatus::Downloading | DownloadStatus::Seeding
                        )
                        && !other.torrent_gid.is_empty()
                        && other.torrent_gid.eq_ignore_ascii_case(&ih_key)
                })
            };
            if dup_in_downloads {
                return Err(NetError::Other(
                    "A torrent with the same infohash is already actively downloading or seeding."
                        .into(),
                ));
            }
            let mut active = self.active_torrent_infohashes.lock();
            if let Some(owner) = active.get(&ih_key)
                && owner != download_id
            {
                return Err(NetError::Other(
                    "A torrent with the same infohash is already actively downloading or seeding."
                        .into(),
                ));
            }
            active.insert(ih_key.clone(), download_id.to_string());
            Some(TorrentInfohashGuard {
                map: Arc::clone(&self.active_torrent_infohashes),
                infohash: ih_key,
                download_id: download_id.to_string(),
            })
        } else {
            None
        };

        // Resume existing GID ONLY if still alive AND compatible with `effective_kind`
        // (never resume an unencrypted `Native` GID after `torrent_require_encryption` was enabled).
        let mut gid = item.torrent_gid.clone();
        let mut resumed_existing = false;
        if !gid.is_empty() {
            let recorded_kind = self.torrent_gid_engines.lock().get(&gid).copied();
            let engine_compatible = match recorded_kind {
                Some(prev_kind) => prev_kind == effective_kind,
                None => !settings.torrent_require_encryption,
            };
            if !engine_compatible {
                self.torrent_gid_engines.lock().remove(&gid);
                let _ = self.torrents.remove(&gid, false).await;
                gid.clear();
            } else if let Ok(st) = self.torrents.poll_stats(&gid).await {
                if st.state != "removed" {
                    let already_stopping = cancel_token.load(Ordering::Acquire)
                        || pause_token.load(Ordering::Acquire)
                        || self.shutting_down.load(Ordering::Acquire);
                    if !already_stopping {
                        let _ = self.torrents.resume(&gid).await;
                        self.torrents
                            .update_limits(
                                settings.speed_limit_kbps,
                                settings.torrent_upload_limit_kbps,
                                Some(settings.torrent_max_peers),
                                Some(settings.torrent_sequential),
                            )
                            .await;
                    }
                    resumed_existing = true;
                } else {
                    self.torrent_gid_engines.lock().remove(&gid);
                    gid.clear();
                }
            } else {
                self.torrent_gid_engines.lock().remove(&gid);
                gid.clear();
            }
        }

        if gid.is_empty() {
            let (new_gid, kind) = if let Some(ref raw) = raw_torrent_bytes {
                self.torrents
                    .add_torrent_bytes(raw, &save_dir, settings)
                    .await
                    .map_err(NetError::Other)?
            } else {
                let magnet = if item.url.to_ascii_lowercase().starts_with("magnet:") {
                    item.url.as_str()
                } else {
                    item.resolved_url.as_str()
                };
                self.torrents
                    .add_magnet(magnet, &save_dir, settings)
                    .await
                    .map_err(NetError::Other)?
            };
            debug!(
                id = %download_id,
                engine = kind.as_str(),
                require_encryption = settings.torrent_require_encryption,
                sequential = settings.torrent_sequential,
                "Started BitTorrent transfer"
            );
            gid = new_gid;
            self.torrent_gid_engines.lock().insert(gid.clone(), kind);
            let mut persisted_gid = false;
            let removed_concurrently = {
                let mut map = self.downloads.write();
                match map.get_mut(download_id) {
                    Some(it) => {
                        let cancelled = cancel_token.load(Ordering::Acquire);
                        let shutting_down = self.shutting_down.load(Ordering::Acquire);
                        if (!cancelled || shutting_down)
                            && (self.is_current_worker(download_id, run_id)
                                || self.is_io_owner(download_id, run_id))
                        {
                            it.torrent_gid = gid.clone();
                            self.persist_download(it, false);
                            persisted_gid = true;
                        }
                        false
                    }
                    None => true,
                }
            };
            if removed_concurrently || !persisted_gid {
                self.torrent_gid_engines.lock().remove(&gid);
                let _ = self.torrents.remove(&gid, false).await;
                let cancelled = cancel_token.load(Ordering::Acquire);
                let shutting_down = self.shutting_down.load(Ordering::Acquire);
                return Err(if shutting_down {
                    NetError::Paused
                } else if removed_concurrently || cancelled {
                    NetError::Cancelled
                } else {
                    NetError::Paused
                });
            }
        }

        let prior_ul_bytes = item.uploaded_bytes;
        let mut prior_seed_secs = item.seeding_elapsed_secs;
        let mut session_ul_baseline: Option<u64> = if resumed_existing { None } else { Some(0) };
        let mut seeding_started_at: Option<Instant> = None;
        let mut was_seeding = false;
        let mut meta_started_at = Instant::now();
        let mut last_persist = Instant::now();
        let mut checked_disk_total = 0u64;
        let mut final_name = item.filename.clone();
        let mut completed_cleanly = false;

        loop {
            let cancelled = cancel_token.load(Ordering::Acquire);
            if self.shutting_down.load(Ordering::Acquire) {
                if self.is_current_worker(download_id, run_id) {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Paused);
            }
            if cancelled {
                // `gid` has already been persisted onto `it.torrent_gid`, so pause here and let
                // `remove_downloads_internal` / `redownload_item` call `self.torrents.remove`
                // with the authoritative `delete_files` flag after awaiting worker exit.
                if self.is_current_worker(download_id, run_id)
                    || self.is_io_owner(download_id, run_id)
                    || !self.downloads.read().contains_key(download_id)
                {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Cancelled);
            }
            if pause_token.load(Ordering::Acquire) || !self.is_current_worker(download_id, run_id) {
                if self.is_current_worker(download_id, run_id) {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Paused);
            }

            let stats = self
                .torrents
                .poll_stats(&gid)
                .await
                .map_err(NetError::Other)?;

            if pause_token.load(Ordering::Acquire)
                || cancel_token.load(Ordering::Acquire)
                || self.shutting_down.load(Ordering::Acquire)
                || !self.is_current_worker(download_id, run_id)
            {
                break;
            }

            if stats.state == "error" {
                if self.is_current_worker(download_id, run_id) {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Other(if stats.error.is_empty() {
                    "BitTorrent engine reported an error".into()
                } else {
                    stats.error
                }));
            }
            if stats.state == "removed" {
                return Err(NetError::Other(
                    "Torrent disappeared from the BitTorrent backend".into(),
                ));
            }

            let now = Instant::now();
            if stats.total_bytes == 0 && stats.peers == 0 && stats.seeders == 0 {
                if now.duration_since(meta_started_at).as_secs_f64()
                    >= TORRENT_ZERO_PEER_METADATA_TIMEOUT_SECS
                {
                    if self.is_current_worker(download_id, run_id) {
                        self.torrent_gid_engines.lock().remove(&gid);
                        let _ = self.torrents.remove(&gid, false).await;
                        let mut map = self.downloads.write();
                        if let Some(it) = map.get_mut(download_id) {
                            it.torrent_gid.clear();
                            self.persist_download(it, false);
                        }
                    }
                    return Err(NetError::Other(
                        "Magnet metadata timed out after 5 minutes with 0 peers — retry when peers are online."
                            .into(),
                    ));
                }
            } else {
                meta_started_at = now;
            }

            if stats.total_bytes > checked_disk_total {
                let net_need = stats.total_bytes.saturating_sub(stats.downloaded_bytes);
                if let Err(e) = ensure_disk_space(&save_dir, net_need, None) {
                    if self.is_current_worker(download_id, run_id) {
                        let _ = self.torrents.pause(&gid).await;
                    }
                    return Err(NetError::InsufficientDiskSpace(e));
                }
                checked_disk_total = stats.total_bytes;
            }

            if !stats.name.trim().is_empty() {
                final_name = sanitize_filename(&stats.name);
            }

            let session_ul = stats.uploaded_bytes;
            let base = match session_ul_baseline {
                Some(b) if session_ul >= b => b,
                _ => {
                    session_ul_baseline = Some(session_ul);
                    session_ul
                }
            };
            let cum_ul_bytes = prior_ul_bytes.saturating_add(session_ul.saturating_sub(base));
            let raw_ratio = if stats.total_bytes > 0 {
                cum_ul_bytes as f64 / stats.total_bytes as f64
            } else {
                0.0
            };

            let seeding_now =
                stats.is_finished || stats.state == "seeding" || stats.state == "complete";
            if seeding_now {
                if seeding_started_at.is_none() {
                    seeding_started_at = Some(now);
                }
            } else if let Some(started) = seeding_started_at.take() {
                prior_seed_secs += now.duration_since(started).as_secs_f64();
            }
            let cum_seed_secs = prior_seed_secs
                + seeding_started_at
                    .map(|s| now.duration_since(s).as_secs_f64())
                    .unwrap_or(0.0);

            let dl_bps = if seeding_now {
                0.0
            } else {
                stats.speed_bps as f64
            };
            let ul_bps = stats.upload_bps as f64;
            let eta = if !seeding_now
                && stats.total_bytes > stats.downloaded_bytes
                && dl_bps > 1.0
            {
                ((stats.total_bytes - stats.downloaded_bytes) as f64 / dl_bps) as u64
            } else {
                0
            };

            self.last_progress_at
                .lock()
                .insert(download_id.to_string(), now);

            let to_persist = {
                let mut map = self.downloads.write();
                let Some(it) = map.get_mut(download_id) else {
                    break;
                };
                if !self.is_current_worker(download_id, run_id)
                    || pause_token.load(Ordering::Acquire)
                    || cancel_token.load(Ordering::Acquire)
                    || self.shutting_down.load(Ordering::Acquire)
                {
                    break;
                }
                if !final_name.is_empty() {
                    it.filename = final_name.clone();
                }
                if stats.total_bytes > 0 {
                    it.total_bytes = stats.total_bytes;
                }
                it.downloaded_bytes = stats.downloaded_bytes;
                it.speed_bps = dl_bps;
                it.upload_bps = ul_bps;
                it.seeders = stats.seeders;
                it.peers = stats.peers;
                it.uploaded_bytes = cum_ul_bytes;
                it.seeding_elapsed_secs = cum_seed_secs;
                it.share_ratio = (raw_ratio * 100.0).round() / 100.0;
                it.eta_seconds = eta;
                it.status = if seeding_now {
                    DownloadStatus::Seeding
                } else {
                    DownloadStatus::Downloading
                };
                if last_persist.elapsed() >= Duration::from_secs(2) {
                    last_persist = now;
                    Some(it.clone())
                } else {
                    None
                }
            };
            if let Some(it) = to_persist {
                self.persist_download_progress(&it);
            }

            if seeding_now {
                if !was_seeding {
                    was_seeding = true;
                    self.emit_downloads_updated(false);
                    // Free download slot immediately for queued downloads on transition to seeding!
                    self.scheduler_notify.notify_one();
                }
                let cur_settings = self.settings.read().clone();
                let target_ratio = cur_settings.torrent_seed_ratio.max(0.0);
                let target_mins = cur_settings.torrent_seed_time_mins;
                // Consume stop-seeding flag strictly inside `seeding_now` so it can never abort
                // an incomplete download or leak across retries.
                let stop_flag = self.stop_seed_flags.lock().remove(download_id);
                let seed_done = stop_flag
                    || (target_ratio <= 0.0 && target_mins == 0)
                    || (target_ratio > 0.0 && raw_ratio >= target_ratio)
                    || (target_mins > 0 && cum_seed_secs >= (target_mins as f64) * 60.0)
                    || stats.state == "complete";

                if seed_done {
                    let cancelled = cancel_token.load(Ordering::Acquire);
                    let shutting_down = self.shutting_down.load(Ordering::Acquire);
                    let can_finalize_seed = (!cancelled || shutting_down)
                        && (self.is_current_worker(download_id, run_id)
                            || (self.is_io_owner(download_id, run_id)
                                && self.worker_run_ids.lock().contains_key(download_id)));
                    if !can_finalize_seed {
                        break;
                    }
                    self.torrent_gid_engines.lock().remove(&gid);
                    let _ = self.torrents.remove(&gid, false).await;
                    {
                        let mut map = self.downloads.write();
                        if let Some(it) = map.get_mut(download_id)
                            && self.can_commit_promoted_metadata_locked(
                                download_id,
                                run_id,
                                cancel_token,
                                it,
                            )
                        {
                            it.torrent_gid.clear();
                            it.uploaded_bytes = cum_ul_bytes;
                            it.seeding_elapsed_secs = cum_seed_secs;
                            self.persist_download(it, false);
                        }
                    }
                    completed_cleanly = true;
                    break;
                }
            } else {
                was_seeding = false;
            }

            let _ = wait_or_cancel(
                tokio::time::sleep(Duration::from_millis(500)),
                None,
                pause_token,
                cancel_token,
                Some(pause_notify),
                Some(cancel_notify),
                None,
            )
            .await;
        }

        if self.is_current_worker(download_id, run_id) {
            self.stop_seed_flags.lock().remove(download_id);
        }

        if !completed_cleanly {
            let cancelled = cancel_token.load(Ordering::Acquire);
            if self.shutting_down.load(Ordering::Acquire) {
                if self.is_current_worker(download_id, run_id) {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Paused);
            }
            if cancelled {
                // `gid` has already been persisted onto `it.torrent_gid`, so pause here and let
                // `remove_downloads_internal` / `redownload_item` call `self.torrents.remove`
                // with the authoritative `delete_files` flag after awaiting worker exit.
                if self.is_current_worker(download_id, run_id)
                    || self.is_io_owner(download_id, run_id)
                    || !self.downloads.read().contains_key(download_id)
                {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Cancelled);
            }
            if self.is_current_worker(download_id, run_id) {
                let _ = self.torrents.pause(&gid).await;
            }
            return Err(NetError::Paused);
        }

        let candidate = save_dir.join(&final_name);
        if win_long_fs_path(&candidate).exists() {
            Ok(Some(candidate))
        } else {
            Ok(None)
        }
    }

    // ── Route Failover, Reconnect & Cookie Helpers ─────────────────────────

    /// Record a host/route quota cooldown (shared across HTTP `QuotaCooldown` and
    /// `MegaQuotaExceeded`), cooling the base proxy ID once rotating circuit attempts
    /// or total route hops exceed their caps and keeping `last_quota_state` synchronized.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_quota_cooldown_for_route(
        &self,
        q_hk: &str,
        wait_seconds: f64,
        exact: bool,
        reason: &str,
        route: &RouteSpec,
        tried_routes: &mut HashSet<String>,
        route_hops: &mut usize,
        rotating_earliest: &mut RotatingEarliestMap,
        last_quota_state: &mut Option<LastQuotaState>,
    ) -> (f64, String, bool) {
        let mut reset_ts =
            self.quotas
                .set_cooldown(q_hk, wait_seconds, reason, exact, &route.route_id);
        *last_quota_state = Some(LastQuotaState {
            host_key: q_hk.to_string(),
            reset_ts,
            reason: reason.to_string(),
        });
        tried_routes.insert(route.route_id.clone());
        *route_hops += 1;

        let base_pid = base_proxy_id(&route.route_id).to_string();
        let is_rot_circuit = !route.is_direct && route.route_id.contains('#');
        if !route.is_direct && !is_rot_circuit {
            tried_routes.insert(base_pid.clone());
        } else if is_rot_circuit {
            let key = (q_hk.to_string(), base_pid.clone());
            let entry = rotating_earliest.entry(key.clone()).or_insert((
                reset_ts,
                wait_seconds,
                exact,
                reason.to_string(),
            ));
            if reset_ts < entry.0 {
                *entry = (reset_ts, wait_seconds, exact, reason.to_string());
            }
            let rot_attempts = tried_routes
                .iter()
                .filter(|r| **r == base_pid || r.starts_with(&format!("{base_pid}#")))
                .count();
            if rot_attempts >= MAX_ROTATING_PROXY_CIRCUITS || *route_hops > MAX_ROUTE_FAILOVER_HOPS
            {
                self.cool_rotating_base_proxy(
                    q_hk,
                    &base_pid,
                    tried_routes,
                    rotating_earliest,
                    &mut reset_ts,
                    last_quota_state,
                );
            }
        }
        (reset_ts, base_pid, is_rot_circuit)
    }

    /// Check if an alternate route exists after a quota hit; if `!can_hop` on a rotating
    /// proxy circuit whose `base_pid` has not been cooled yet, cool `base_pid` and update
    /// `last_quota_state` consistently so the 500ms quota auto-resume loop cannot spin.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finalize_quota_route_hop(
        &self,
        settings: &AppSettings,
        q_hk: &str,
        orig_url: &str,
        quality_label: &str,
        base_pid: &str,
        is_rot_circuit: bool,
        route_hops: usize,
        tried_routes: &mut HashSet<String>,
        rotating_earliest: &RotatingEarliestMap,
        reset_ts: &mut f64,
        last_quota_state: &mut Option<LastQuotaState>,
    ) -> bool {
        let can_hop = route_hops <= MAX_ROUTE_FAILOVER_HOPS
            && self.has_alternate_route(settings, q_hk, orig_url, quality_label, tried_routes);
        if !can_hop && is_rot_circuit && !tried_routes.contains(base_pid) {
            self.cool_rotating_base_proxy(
                q_hk,
                base_pid,
                tried_routes,
                rotating_earliest,
                reset_ts,
                last_quota_state,
            );
        }
        can_hop
    }

    fn cool_rotating_base_proxy(
        &self,
        q_hk: &str,
        base_pid: &str,
        tried_routes: &mut HashSet<String>,
        rotating_earliest: &RotatingEarliestMap,
        reset_ts: &mut f64,
        last_quota_state: &mut Option<LastQuotaState>,
    ) {
        tried_routes.insert(base_pid.to_string());
        let key = (q_hk.to_string(), base_pid.to_string());
        if let Some((min_reset, min_wait, min_exact, min_msg)) =
            rotating_earliest.get(&key).cloned()
        {
            let rem = (min_reset - unix_now_f64()).max(5.0).min(min_wait.max(5.0));
            *reset_ts = self
                .quotas
                .set_cooldown(q_hk, rem, &min_msg, min_exact, base_pid);
            *last_quota_state = Some(LastQuotaState {
                host_key: q_hk.to_string(),
                reset_ts: *reset_ts,
                reason: min_msg,
            });
        }
    }

    pub(crate) fn has_alternate_route(
        &self,
        settings: &AppSettings,
        host_key: &str,
        url: &str,
        quality_label: &str,
        tried_routes: &HashSet<String>,
    ) -> bool {
        match self.proxies.pick_route(
            settings,
            &self.quotas,
            url,
            host_key,
            quality_label,
            tried_routes,
            None,
        ) {
            Ok(cand) => {
                if tried_routes.contains(&cand.route_id) {
                    return false;
                }
                if cand.is_direct
                    && !host_key.is_empty()
                    && self.quotas.is_route_cooling(host_key, &cand.route_id).is_some()
                {
                    return false;
                }
                true
            }
            Err(_) => false,
        }
    }

    fn prepare_item_for_route_hop(
        &self,
        download_id: &str,
        run_id: u64,
        orig_url: &str,
        is_debrid: bool,
    ) {
        let mut stale_part: Option<PathBuf> = None;
        {
            let mut map = self.downloads.write();
            if self.is_current_worker(download_id, run_id)
                && let Some(it) = map.get_mut(download_id)
            {
                if !it.resolved_url.is_empty()
                    && !it.resolved_url.starts_with("mega-node://")
                    && !it.resolved_url.starts_with("torrent-")
                {
                    it.etag.clear();
                    it.last_modified.clear();
                    if it.quality_label != "Captured"
                        && !it.engine.eq_ignore_ascii_case("webkit")
                        && (is_file_host(orig_url) || is_debrid)
                    {
                        it.resolved_url.clear();
                    }
                }
                if !it.chunks.is_empty() {
                    it.supports_range = true;
                }
                if !it.supports_range && it.chunks.is_empty() {
                    let target = PathBuf::from(&it.save_dir).join(sanitize_filename(&it.filename));
                    stale_part = Some(part_path(&target));
                    it.downloaded_bytes = 0;
                    it.chunks.clear();
                }
                self.persist_download(it, false);
            }
        }
        if let Some(sp) = stale_part
            && win_long_fs_path(&sp).exists()
        {
            let _ = safe_unlink(&sp);
        }
    }

    fn safe_reconnect_eligible(&self, settings: &AppSettings, host_key: &str, url: &str) -> bool {
        settings.reconnect_enabled
            && !settings.reconnect_command.trim().is_empty()
            && !settings.proxy_mode.eq_ignore_ascii_case("always_proxy")
            && !is_loopback_url(url)
            && (host_key.is_empty() || is_ip_scoped_quota_host(host_key))
    }

    #[allow(clippy::too_many_arguments)]
    async fn trigger_worker_reconnect(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        settings: &AppSettings,
        host_key: &str,
        orig_url: &str,
        is_debrid: bool,
        non_ip_locked: bool,
        tried_routes: &mut HashSet<String>,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> bool {
        let is_stopped = || {
            // Load `cancel_token` strictly BEFORE `shutting_down`.
            let cancelled = cancel_token.load(Ordering::Acquire);
            cancelled
                || pause_token.load(Ordering::Acquire)
                || self.shutting_down.load(Ordering::Acquire)
                || !self.is_current_worker(download_id, run_id)
        };
        if is_stopped() {
            return false;
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let w_eng = Arc::clone(self);
        let w_id = download_id.to_string();
        let w_cancel = Arc::clone(cancel_token);
        let w_pause = Arc::clone(pause_token);
        let w_cn = Arc::clone(cancel_notify);
        let w_pn = Arc::clone(pause_notify);
        let w_out = Arc::clone(&stop_flag);
        let watcher_guard = AbortOnDrop(tokio::spawn(async move {
            loop {
                let cn_fut = w_cn.notified();
                let pn_fut = w_pn.notified();
                tokio::pin!(cn_fut);
                tokio::pin!(pn_fut);
                cn_fut.as_mut().enable();
                pn_fut.as_mut().enable();
                let cancelled = w_cancel.load(Ordering::Acquire);
                if cancelled
                    || w_pause.load(Ordering::Acquire)
                    || w_eng.shutting_down.load(Ordering::Acquire)
                    || !w_eng.is_current_worker(&w_id, run_id)
                {
                    w_out.store(true, Ordering::Release);
                    break;
                }
                tokio::select! {
                    biased;
                    _ = cn_fut => {}
                    _ = pn_fut => {}
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                }
            }
        }));

        let hooks = self.build_reconnect_hooks();
        let res = self
            .reconnect
            .try_reconnect(
                settings,
                &self.quotas,
                &hooks,
                download_id,
                &stop_flag,
                &self.shutting_down,
                false,
                None,
            )
            .await;
        drop(watcher_guard);

        if res.ok {
            if is_stopped() {
                return false;
            }
            for direct_id in DUAL_STACK_DIRECT_IDS {
                tried_routes.remove(*direct_id);
            }
            if !non_ip_locked {
                self.prepare_item_for_route_hop(download_id, run_id, orig_url, is_debrid);
            }
            self.emit_toast(
                "info",
                "IP Reconnected",
                format!("{} — retrying {host_key}", res.message),
                false,
                "",
            );
            true
        } else {
            false
        }
    }

    pub(crate) fn pause_item_on_quota(
        &self,
        download_id: &str,
        run_id: u64,
        host_key: &str,
        fallback_reset_ts: f64,
        reason: &str,
    ) {
        let settings = self.settings.read().clone();
        let all_candidates = self.proxies.candidate_route_ids(&settings);

        let (updated, shutting_down) = {
            let mut map = self.downloads.write();
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if let Some(it) = map.get_mut(download_id) {
                if !self.is_current_worker(download_id, run_id)
                    || matches!(it.status, DownloadStatus::Completed | DownloadStatus::Queued)
                    || (it.status == DownloadStatus::Extracting && shutting_down)
                {
                    return;
                }
                let eff_hk = if !host_key.is_empty() {
                    host_key.to_string()
                } else if !it.host_key.is_empty() {
                    it.host_key.clone()
                } else {
                    let target_url = if it.resolved_url.starts_with("http://")
                        || it.resolved_url.starts_with("https://")
                    {
                        it.resolved_url.as_str()
                    } else {
                        it.url.as_str()
                    };
                    let h1 = host_key_from_url(target_url);
                    if h1.is_empty() {
                        host_key_from_url(&it.url)
                    } else {
                        h1
                    }
                };
                let (routes, fail_closed) = Self::effective_quota_routes_for_item(
                    &settings,
                    &all_candidates,
                    it,
                    &eff_hk,
                );
                let earliest = if !eff_hk.is_empty() && !fail_closed && !routes.is_empty() {
                    let e = self.quotas.get_earliest_cooldown(&eff_hk, &routes);
                    if e > 0.0 {
                        e
                    } else {
                        fallback_reset_ts
                    }
                } else {
                    fallback_reset_ts
                };

                it.status = DownloadStatus::Paused;
                it.speed_bps = 0.0;
                it.upload_bps = 0.0;
                it.eta_seconds = 0;
                if !host_key.is_empty() {
                    it.host_key = host_key.to_string();
                } else if it.host_key.is_empty() && !eff_hk.is_empty() {
                    it.host_key = eff_hk;
                }
                it.quota_reset_at = earliest;
                it.error = self.redact_error(reason, None);
                self.persist_download(it, false);
                (true, shutting_down)
            } else {
                (false, shutting_down)
            }
        };
        if updated && !shutting_down {
            self.emit_downloads_updated(true);
        }
    }

    pub(crate) fn mark_item_paused_if_current(&self, download_id: &str, run_id: u64) {
        let (updated, shutting_down) = {
            let mut map = self.downloads.write();
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if let Some(it) = map.get_mut(download_id) {
                if !self.is_current_worker(download_id, run_id)
                    || matches!(it.status, DownloadStatus::Completed | DownloadStatus::Queued)
                    || (it.status == DownloadStatus::Extracting && shutting_down)
                {
                    return;
                }
                it.status = DownloadStatus::Paused;
                it.speed_bps = 0.0;
                it.upload_bps = 0.0;
                it.eta_seconds = 0;
                self.persist_download(it, false);
                (true, shutting_down)
            } else {
                (false, shutting_down)
            }
        };
        if updated && !shutting_down {
            self.emit_downloads_updated(true);
        }
    }

    fn mark_item_failed_if_current(&self, download_id: &str, run_id: u64, err_msg: &str) {
        let (updated, shutting_down, failed_filename) = {
            let mut map = self.downloads.write();
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if let Some(it) = map.get_mut(download_id) {
                if !self.is_current_worker(download_id, run_id)
                    || matches!(
                        it.status,
                        DownloadStatus::Completed
                            | DownloadStatus::Queued
                            | DownloadStatus::Paused
                    )
                    || (it.status == DownloadStatus::Extracting && shutting_down)
                {
                    return;
                }
                if shutting_down {
                    it.status = DownloadStatus::Paused;
                    it.speed_bps = 0.0;
                    it.upload_bps = 0.0;
                    it.eta_seconds = 0;
                } else {
                    it.status = DownloadStatus::Failed;
                    it.speed_bps = 0.0;
                    it.upload_bps = 0.0;
                    it.eta_seconds = 0;
                    it.error = err_msg.to_string();
                }
                let fname = it.filename.clone();
                self.persist_download(it, false);
                (true, shutting_down, fname)
            } else {
                (false, shutting_down, String::new())
            }
        };
        if updated && !shutting_down {
            self.emit_downloads_updated(true);
            let body = if err_msg.is_empty() {
                failed_filename
            } else {
                format!("{failed_filename}: {err_msg}")
            };
            self.emit_notification("Download Failed", body);
        }
    }

    /// Load an RFC 6265-scoped `Cookie` header for `url`.
    /// ALWAYS loads `capture-cookies.txt` (when present) and merges it with desktop browser /
    /// custom `cookies.txt` cookies even when `is_captured == false` so Cloudflare `cf_clearance`
    /// and host login sessions solved once in Capture Browser are automatically reused on
    /// subsequent normal downloads, expired-URL re-resolutions, and LinkGrabber probes.
    pub(crate) async fn load_cookie_header_for_url(
        &self,
        url: &str,
        is_captured: bool,
        settings: &AppSettings,
    ) -> Option<String> {
        let url_s = url.to_string();
        let browser = if is_captured {
            String::new()
        } else {
            settings.cookies_browser.clone()
        };
        let custom = if is_captured || settings.cookies_file.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(settings.cookies_file.trim()))
        };
        tokio::task::spawn_blocking(move || {
            let capture_cks = load_capture_cookies();
            let browser_cks = if !browser.is_empty() && browser != "none" {
                load_browser_cookies(&browser, custom.as_deref(), Some(&url_s)).unwrap_or_default()
            } else {
                Vec::new()
            };
            merge_and_format_cookie_header(capture_cks, browser_cks, &url_s)
        })
        .await
        .ok()
        .flatten()
    }

    /// Attach an RFC 6265-scoped `Cookie` header to `extra_headers` after optional
    /// `resolve_file_host()` rewriting. When `target_url != initial_target_url`, discards
    /// `initial_cookie` and reloads cookies scoped specifically for `target_url` so
    /// filehoster or `Secure` cookies are never leaked cross-site or over an HTTP downgrade.
    pub(crate) async fn attach_post_resolution_cookie(
        &self,
        extra_headers: &mut HashMap<String, String>,
        initial_target_url: &str,
        target_url: &str,
        initial_cookie: Option<String>,
        is_captured: bool,
        settings: &AppSettings,
    ) {
        if extra_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("cookie"))
        {
            return;
        }
        let scoped_cookie = if target_url != initial_target_url {
            self.load_cookie_header_for_url(target_url, is_captured, settings)
                .await
        } else {
            initial_cookie
        };
        if let Some(ck) = scoped_cookie
            && !ck.is_empty()
        {
            extra_headers.insert("Cookie".into(), ck);
        }
    }

    pub(crate) fn build_resolver_context(
        &self,
        settings: &AppSettings,
        route: &RouteSpec,
        cookie_header: Option<String>,
        raise_on_cooldown: bool,
    ) -> ResolverContext {
        let always_proxy = settings.proxy_mode.eq_ignore_ascii_case("always_proxy");
        let bypass_debrid = settings.proxy_bypass_debrid;
        let proxy_required_check: Option<aether_resolvers::ProxyRequiredCheck> = if always_proxy {
            Some(Arc::new(move |target: &str| {
                if is_loopback_url(target) {
                    return false;
                }
                if bypass_debrid && is_debrid_cdn_url(target) {
                    return false;
                }
                true
            }))
        } else {
            None
        };

        ResolverContext {
            settings: settings.clone(),
            proxy_url: route.proxy_url.clone(),
            local_address: route.local_address.clone(),
            cookie_header,
            allow_direct_ftp: !always_proxy,
            allow_magnet_cache: true,
            debrid_only: false,
            raise_on_cooldown,
            proxy_required_check,
        }
    }
}

/// Merge capture cookies (higher precedence) with browser/file cookies and format an
/// RFC 6265-scoped `Cookie` header for `target_url`.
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
    if hdr.is_empty() {
        None
    } else {
        Some(hdr)
    }
}

/// Ensure a path is strictly non-empty when building a path inside a directory.
#[allow(dead_code)]
pub(crate) fn safe_join_child(parent: &Path, filename: &str) -> PathBuf {
    parent.join(sanitize_filename(filename))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn torrent_test_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    /// Clean synthetic `http://tracker.example.com:6969/announce` test entries from
    /// `app_data_dir()/torrents/session_private` when every persisted torrent is a synthetic
    /// unit-test artifact, preventing cross-test `librqbit` fast-resume collisions.
    fn purge_synthetic_test_torrent_persistence() {
        let sess_dir = aether_core::platform::app_data_dir()
            .join("torrents")
            .join("session_private");
        let json_path = sess_dir.join("session.json");
        let Ok(raw) = fs::read_to_string(&json_path) else {
            return;
        };
        let tracker_cnt = raw.matches("\"trackers\"").count();
        let synth_cnt = raw
            .matches("http://tracker.example.com:6969/announce")
            .count();
        if tracker_cnt > 0 && tracker_cnt == synth_cnt {
            let _ = aether_core::fs_io::safe_rmtree(&sess_dir);
        }
    }

    #[tokio::test]
    async fn worker_registration_chains_prior_exits_and_invalidates_stale_worker() {
        let dir = tempdir().unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let reg1 = engine.register_worker_task("dl-race");
        assert!(engine.is_current_worker("dl-race", reg1.run_id));
        assert!(reg1.prior_exits.is_empty());

        // Rapid Pause -> Resume spawns worker #2 while worker #1 is still alive
        let reg2 = engine.register_worker_task("dl-race");
        assert!(
            reg1.pause_token.load(Ordering::Acquire),
            "registering worker #2 must signal pause on worker #1"
        );
        assert!(
            !engine.is_current_worker("dl-race", reg1.run_id),
            "worker #1 must observe !is_current_worker so it skips torrents.pause() and stale writes"
        );
        assert!(engine.is_current_worker("dl-race", reg2.run_id));
        assert_eq!(reg2.prior_exits.len(), 1);

        // Worker #2 waits on prior_exits until worker #1's ActiveTaskGuard drops
        let eng_w1 = Arc::clone(&engine);
        let guard1 = ActiveTaskGuard::worker(eng_w1, "dl-race".into(), reg1.run_id, reg1.exit_guard);
        let waiter = tokio::spawn(async move {
            for p in reg2.prior_exits {
                p.wait().await;
            }
            true
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !waiter.is_finished(),
            "worker #2 must stay blocked until worker #1 exits"
        );

        // Drop worker #1 guard -> worker #2 unblocks immediately, worker #2's tokens remain intact!
        drop(guard1);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), waiter)
                .await
                .unwrap()
                .unwrap()
        );
        assert!(engine.is_current_worker("dl-race", reg2.run_id));
        assert!(engine.workers.lock().contains_key("dl-race"));

        // Drop worker #2 guard -> maps become clean
        let guard2 = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            "dl-race".into(),
            reg2.run_id,
            reg2.exit_guard,
        );
        drop(guard2);
        assert!(!engine.workers.lock().contains_key("dl-race"));
        assert!(engine.active_tasks.lock().is_empty());

        engine.shutdown().await;
    }

    #[test]
    fn torrent_infohash_reservation_blocks_concurrent_duplicate_and_releases_on_drop() {
        let dir = tempdir().unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        let ih = "0123456789abcdef0123456789abcdef01234567".to_string();

        let guard1 = {
            let mut map = engine.active_torrent_infohashes.lock();
            map.insert(ih.clone(), "dl-1".into());
            TorrentInfohashGuard {
                map: Arc::clone(&engine.active_torrent_infohashes),
                infohash: ih.clone(),
                download_id: "dl-1".into(),
            }
        };

        // Second download with the same infohash sees conflict immediately
        {
            let map = engine.active_torrent_infohashes.lock();
            assert_eq!(map.get(&ih).map(String::as_str), Some("dl-1"));
        }

        // Dropping guard1 releases the reservation atomically
        drop(guard1);
        assert!(!engine.active_torrent_infohashes.lock().contains_key(&ih));
    }

    #[tokio::test]
    async fn rapid_pause_resume_pause_still_pauses_active_torrent_in_backend() {
        let _torrent_lock = torrent_test_lock().lock().await;
        purge_synthetic_test_torrent_persistence();
        use aether_resolvers::bencode::{bencode, BencodeValue};
        use std::collections::BTreeMap;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        let settings = engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.torrent_engine = "native".into();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        // Build a private `.torrent` (no DHT / no external trackers) and start it in `self.torrents`
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(65536));
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"pause-race.iso".to_vec()));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xCD; 80]));
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw_torrent = bencode(&BencodeValue::Dict(root));

        let (gid, _kind) = engine
            .torrents
            .add_torrent_bytes(&raw_torrent, &dl_dir, &settings)
            .await
            .unwrap();

        let pre_stats = engine.torrents.poll_stats(&gid).await.unwrap();
        assert_ne!(
            pre_stats.state, "paused",
            "freshly added torrent must start active/initializing before pause test"
        );

        let mut item = DownloadItem::new(
            "magnet:?xt=urn:btih:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            "pause-race.iso".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.engine = "torrent".into();
        item.status = DownloadStatus::Downloading;
        item.torrent_gid = gid.clone();
        let dl_id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(dl_id.clone(), item);

        // Simulate rapid Pause -> Resume -> Pause:
        // Worker #1 is superseded by Worker #2 so Worker #1 skips `torrents.pause(&gid)`.
        let reg1 = engine.register_worker_task(&dl_id);
        let guard1 = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dl_id.clone(),
            reg1.run_id,
            reg1.exit_guard,
        );

        // Worker #2 is registered behind Worker #1's exit barrier and spawned.
        let reg2 = engine.register_worker_task(&dl_id);
        assert_eq!(reg2.prior_exits.len(), 1);
        let eng_w2 = Arc::clone(&engine);
        let id_w2 = dl_id.clone();
        let w2_handle = tokio::spawn(async move {
            eng_w2.run_download_worker(id_w2, reg2).await;
        });

        // User pauses AGAIN while Worker #2 is still waiting on `prior_exits`!
        assert!(engine.pause_download(&dl_id));

        // Now Worker #1 finishes exiting (without calling `torrents.pause`), unblocking Worker #2
        // into the early `Err(NetError::Paused)` path right after `for prev in prior_exits`.
        drop(guard1);
        tokio::time::timeout(Duration::from_secs(5), w2_handle)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            engine.downloads.read().get(&dl_id).unwrap().status,
            DownloadStatus::Paused
        );
        let post_stats = engine.torrents.poll_stats(&gid).await.unwrap();
        assert_eq!(
            post_stats.state, "paused",
            "early NetError::Paused exit in run_download_worker MUST pause active BitTorrent GID in backend"
        );

        let _ = engine.torrents.remove(&gid, false).await;
        engine.shutdown().await;
        purge_synthetic_test_torrent_persistence();
    }

    #[tokio::test]
    async fn pause_then_resume_to_queued_while_slots_full_is_not_reverted_by_exiting_worker() {
        let _torrent_lock = torrent_test_lock().lock().await;
        purge_synthetic_test_torrent_persistence();
        use aether_resolvers::bencode::{bencode, BencodeValue};
        use std::collections::BTreeMap;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        let settings = engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.max_concurrent = 1;
                s.torrent_engine = "native".into();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        // Fill the sole max_concurrent slot with another active download
        let mut blocker = DownloadItem::new(
            "https://example.com/blocker.bin".into(),
            "blocker.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        blocker.status = DownloadStatus::Downloading;
        let blocker_id = blocker.id.clone();
        engine.db.upsert_download(&blocker, true).unwrap();
        engine.downloads.write().insert(blocker_id.clone(), blocker);

        // Helper to build a private `.torrent` (no external trackers / no DHT)
        let make_private_torrent = |name: &str, byte: u8| {
            let mut info = BTreeMap::new();
            info.insert(b"length".to_vec(), BencodeValue::Int(65536));
            info.insert(b"name".to_vec(), BencodeValue::Bytes(name.as_bytes().to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![byte; 80]));
            info.insert(b"private".to_vec(), BencodeValue::Int(1));
            let mut root = BTreeMap::new();
            root.insert(
                b"announce".to_vec(),
                BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
            );
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            bencode(&BencodeValue::Dict(root))
        };

        // Case 1: Worker blocked on prior exit -> Pause -> Immediate Resume while max_concurrent=1 is full
        let raw1 = make_private_torrent("queued-race-1.iso", 0xAA);
        let (gid1, _) = engine
            .torrents
            .add_torrent_bytes(&raw1, &dl_dir, &settings)
            .await
            .unwrap();

        let mut item1 = DownloadItem::new(
            "magnet:?xt=urn:btih:1111111111111111111111111111111111111111".into(),
            "queued-race-1.iso".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item1.engine = "torrent".into();
        item1.status = DownloadStatus::Downloading;
        item1.torrent_gid = gid1.clone();
        let dl_id1 = item1.id.clone();
        engine.db.upsert_download(&item1, true).unwrap();
        engine.downloads.write().insert(dl_id1.clone(), item1);

        let reg_hold = engine.register_worker_task(&dl_id1);
        let guard_hold = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dl_id1.clone(),
            reg_hold.run_id,
            reg_hold.exit_guard,
        );
        let reg_w = engine.register_worker_task(&dl_id1);
        let run_id_w = reg_w.run_id;
        let eng_w = Arc::clone(&engine);
        let id_w = dl_id1.clone();
        let w_handle = tokio::spawn(async move {
            eng_w.run_download_worker(id_w, reg_w).await;
        });

        // Pause -> immediately resume to Queued while max_concurrent=1 slot is occupied by `blocker`
        assert!(engine.pause_download(&dl_id1));
        assert!(engine.resume_download(&dl_id1));
        assert_eq!(
            engine.downloads.read().get(&dl_id1).unwrap().status,
            DownloadStatus::Queued
        );
        assert!(
            engine.is_current_worker(&dl_id1, run_id_w),
            "no successor worker should be spawned while max_concurrent slots are full"
        );

        // Release barrier so exiting paused worker runs `torrents.pause(&gid1)` + `mark_item_paused_if_current`
        drop(guard_hold);
        tokio::time::timeout(Duration::from_secs(5), w_handle)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            engine.downloads.read().get(&dl_id1).unwrap().status,
            DownloadStatus::Queued,
            "exiting paused worker MUST NOT revert newly resumed Queued item back to Paused"
        );
        let db_status = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_id1)
            .unwrap()
            .status;
        assert_eq!(db_status, DownloadStatus::Queued);
        assert_eq!(
            engine.torrents.poll_stats(&gid1).await.unwrap().state,
            "paused",
            "exiting worker must still pause backend torrent GID cleanly"
        );

        // Case 2: Direct guards on mark_item_paused_if_current, mark_item_failed_if_current, pause_item_on_quota
        let reg_q = engine.register_worker_task(&dl_id1);
        engine.mark_item_paused_if_current(&dl_id1, reg_q.run_id);
        assert_eq!(
            engine.downloads.read().get(&dl_id1).unwrap().status,
            DownloadStatus::Queued
        );
        engine.mark_item_failed_if_current(&dl_id1, reg_q.run_id, "transient error");
        assert_eq!(
            engine.downloads.read().get(&dl_id1).unwrap().status,
            DownloadStatus::Queued
        );
        engine.pause_item_on_quota(&dl_id1, reg_q.run_id, "example", unix_now_f64() + 60.0, "quota");
        assert_eq!(
            engine.downloads.read().get(&dl_id1).unwrap().status,
            DownloadStatus::Queued
        );
        drop(ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dl_id1.clone(),
            reg_q.run_id,
            reg_q.exit_guard,
        ));

        // Case 3: Active `execute_torrent_download` poll loop -> Pause -> Resume while slots full
        let raw2 = make_private_torrent("queued-race-2.iso", 0xBB);
        let (gid2, _) = engine
            .torrents
            .add_torrent_bytes(&raw2, &dl_dir, &settings)
            .await
            .unwrap();

        let mut item2 = DownloadItem::new(
            "magnet:?xt=urn:btih:2222222222222222222222222222222222222222".into(),
            "queued-race-2.iso".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item2.engine = "torrent".into();
        item2.status = DownloadStatus::Downloading;
        item2.torrent_gid = gid2.clone();
        let dl_id2 = item2.id.clone();
        engine.db.upsert_download(&item2, true).unwrap();
        engine.downloads.write().insert(dl_id2.clone(), item2);

        let reg2 = engine.register_worker_task(&dl_id2);
        let eng2 = Arc::clone(&engine);
        let id2 = dl_id2.clone();
        let w2 = tokio::spawn(async move {
            eng2.run_download_worker(id2, reg2).await;
        });

        // Give the torrent worker loop time to enter polling, then Pause -> Resume while slot is full
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(engine.pause_download(&dl_id2));
        assert!(engine.resume_download(&dl_id2));
        assert_eq!(
            engine.downloads.read().get(&dl_id2).unwrap().status,
            DownloadStatus::Queued
        );

        tokio::time::timeout(Duration::from_secs(5), w2)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            engine.downloads.read().get(&dl_id2).unwrap().status,
            DownloadStatus::Queued,
            "exiting execute_torrent_download worker must never clobber Queued back to Downloading/Paused"
        );
        assert_eq!(
            engine.torrents.poll_stats(&gid2).await.unwrap().state,
            "paused"
        );

        let _ = engine.torrents.remove(&gid1, false).await;
        let _ = engine.torrents.remove(&gid2, false).await;
        engine.shutdown().await;
        purge_synthetic_test_torrent_persistence();
    }

    #[tokio::test]
    async fn shutdown_during_extraction_preserves_extracting_in_memory_and_sqlite() {
        use std::io::{Cursor, Write};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        // Part A: Defensive guard in `mark_item_paused_if_current`
        let db_a = dir.path().join("guard.db");
        let eng_a = AetherEngine::open(&db_a).unwrap();
        let mut ext_item = DownloadItem::new(
            "https://example.com/archive.zip".into(),
            "archive.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        ext_item.status = DownloadStatus::Extracting;
        let id_a = ext_item.id.clone();
        eng_a.db.upsert_download(&ext_item, true).unwrap();
        eng_a.downloads.write().insert(id_a.clone(), ext_item);

        let reg_a = eng_a.register_worker_task(&id_a);
        eng_a.shutting_down.store(true, Ordering::SeqCst);
        eng_a.mark_item_paused_if_current(&id_a, reg_a.run_id);

        assert_eq!(
            eng_a.downloads.read().get(&id_a).unwrap().status,
            DownloadStatus::Extracting,
            "mark_item_paused_if_current must preserve Extracting during shutdown"
        );
        let db_a_status = eng_a
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == id_a)
            .unwrap()
            .status;
        assert_eq!(db_a_status, DownloadStatus::Extracting);

        // When NOT shutting down, mark_item_paused_if_current still transitions normally.
        eng_a.shutting_down.store(false, Ordering::SeqCst);
        eng_a.mark_item_paused_if_current(&id_a, reg_a.run_id);
        assert_eq!(
            eng_a.downloads.read().get(&id_a).unwrap().status,
            DownloadStatus::Paused
        );
        drop(ActiveTaskGuard::worker(
            Arc::clone(&eng_a),
            id_a.clone(),
            reg_a.run_id,
            reg_a.exit_guard,
        ));
        eng_a.shutdown().await;

        // Part B: End-to-end `run_download_worker` shutdown during `maybe_extract_completed`
        let db_b = dir.path().join("extract_shutdown.db");
        let eng_b = AetherEngine::open(&db_b).unwrap();
        eng_b
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = true;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        // Build a compact deflated ZIP with many entries so extraction spans enough disk ops
        // for shutdown triggered on the `Extracting` event to interrupt `maybe_extract_completed`.
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            let payload = vec![0u8; 64 * 1024];
            for i in 0..400 {
                zw.start_file(format!("chunk_{i:04}.bin"), opts).unwrap();
                zw.write_all(&payload).unwrap();
            }
            zw.finish().unwrap();
        }
        let zip_b64 = base64::engine::general_purpose::STANDARD.encode(cursor.into_inner());
        let data_url = format!("data:application/zip;base64,{zip_b64}");

        let mut item_b = DownloadItem::new(
            data_url,
            "shutdown_extract_test.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item_b.engine = "data".into();
        item_b.status = DownloadStatus::Downloading;
        item_b.auto_extract = true;
        let id_b = item_b.id.clone();
        eng_b.db.upsert_download(&item_b, true).unwrap();
        eng_b.downloads.write().insert(id_b.clone(), item_b);

        let mut ev_rx = eng_b.subscribe();
        let reg_b = eng_b.register_worker_task(&id_b);
        let eng_worker = Arc::clone(&eng_b);
        let id_worker = id_b.clone();
        let worker_handle = tokio::spawn(async move {
            eng_worker.run_download_worker(id_worker, reg_b).await;
        });

        // Wait for `maybe_extract_completed` to transition the item to Extracting, then shut down
        let saw_extracting = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match ev_rx.recv().await {
                    Ok(EngineEvent::DownloadsUpdated(snap)) => {
                        if snap
                            .downloads
                            .iter()
                            .any(|d| d.id == id_b && d.status == DownloadStatus::Extracting)
                        {
                            return true;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if eng_b
                            .downloads
                            .read()
                            .get(&id_b)
                            .map(|d| d.status == DownloadStatus::Extracting)
                            .unwrap_or(false)
                        {
                            return true;
                        }
                    }
                    Err(_) => return false,
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out waiting for DownloadStatus::Extracting");
        assert!(saw_extracting);

        // Shut down engine while extraction is in progress; worker must exit without clobbering status
        eng_b.shutdown().await;
        tokio::time::timeout(Duration::from_secs(5), worker_handle)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            eng_b.downloads.read().get(&id_b).unwrap().status,
            DownloadStatus::Extracting,
            "shutdown during post-download extraction must preserve Extracting in memory"
        );
        let db_b_status = eng_b
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == id_b)
            .unwrap()
            .status;
        assert_eq!(
            db_b_status,
            DownloadStatus::Extracting,
            "shutdown during post-download extraction must preserve 'extracting' in SQLite (not 'paused')"
        );

        // Reopening the database must run startup crash-recovery and promote 'extracting' -> Completed
        drop(eng_b);
        let reopened = aether_core::database::Database::open(&db_b).unwrap();
        let recovered = reopened
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == id_b)
            .unwrap();
        assert_eq!(
            recovered.status,
            DownloadStatus::Completed,
            "startup crash-recovery must promote preserved 'extracting' row to Completed"
        );
    }

    #[tokio::test]
    async fn cancelled_torrent_worker_retains_io_owner_and_removes_gid_after_cancel_all_tasks() {
        let _torrent_lock = torrent_test_lock().lock().await;
        purge_synthetic_test_torrent_persistence();
        use aether_resolvers::bencode::{bencode, BencodeValue};
        use std::collections::BTreeMap;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        let settings = engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.torrent_engine = "native".into();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        // Build a private `.torrent` (no external trackers / no DHT)
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(65536));
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(b"redl-leak-check.iso".to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xEF; 80]));
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw_torrent = bencode(&BencodeValue::Dict(root));

        let (gid, _kind) = engine
            .torrents
            .add_torrent_bytes(&raw_torrent, &dl_dir, &settings)
            .await
            .unwrap();
        assert_ne!(
            engine.torrents.poll_stats(&gid).await.unwrap().state,
            "removed"
        );

        let mut item = DownloadItem::new(
            "magnet:?xt=urn:btih:3333333333333333333333333333333333333333".into(),
            "redl-leak-check.iso".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.engine = "torrent".into();
        item.status = DownloadStatus::Downloading;
        // Leave `item.torrent_gid` empty in the map (simulating `redownload_item` racing with
        // an in-flight `add_torrent_bytes`/`add_magnet` before `it.torrent_gid` is persisted).
        let dl_id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(dl_id.clone(), item.clone());

        // Register worker and claim I/O ownership just like `run_download_worker` does.
        let reg = engine.register_worker_task(&dl_id);
        let guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dl_id.clone(),
            reg.run_id,
            reg.exit_guard,
        );
        engine.claim_io_owner(&dl_id, reg.run_id);
        assert!(engine.is_current_worker(&dl_id, reg.run_id));
        assert!(engine.is_io_owner(&dl_id, reg.run_id));

        // Simulate `redownload_item` cancelling tasks: `worker_run_ids` is removed while
        // `downloads` still contains `dl_id`, yet `is_io_owner` MUST stay true until guard drop!
        let _exits = engine.cancel_all_tasks_for(&dl_id);
        assert!(reg.cancel_token.load(Ordering::Acquire));
        assert!(
            !engine.is_current_worker(&dl_id, reg.run_id),
            "cancel_all_tasks_for must remove worker_run_ids"
        );
        assert!(
            engine.downloads.read().contains_key(&dl_id),
            "redownload_item keeps the download entry in self.downloads"
        );
        assert!(
            engine.is_io_owner(&dl_id, reg.run_id),
            "cancelled active worker MUST still satisfy is_io_owner until ActiveTaskGuard drops"
        );

        // Pass the already-persisted active GID into `execute_torrent_download`: with `is_io_owner`
        // retained across `cancel_all_tasks_for`, the cancelled worker MUST pause (NOT remove with
        // `delete_files = false`) so `remove_downloads_internal` / `redownload_item` can remove the
        // GID with the authoritative `delete_file` flag after awaiting worker exit.
        item.torrent_gid = gid.clone();
        let res = engine
            .execute_torrent_download(
                &dl_id,
                reg.run_id,
                &item,
                &settings,
                &reg.pause_token,
                &reg.cancel_token,
                &reg.pause_notify,
                &reg.cancel_notify,
            )
            .await;
        assert!(matches!(res, Err(NetError::Cancelled)));
        assert_eq!(
            engine.torrents.poll_stats(&gid).await.unwrap().state,
            "paused",
            "cancelled worker with persisted torrent GID must pause so caller can remove with delete_files"
        );
        let _ = engine.torrents.remove(&gid, false).await;
        assert_eq!(
            engine.torrents.poll_stats(&gid).await.unwrap().state,
            "removed"
        );

        drop(guard);
        assert!(
            !engine.is_io_owner(&dl_id, reg.run_id),
            "ActiveTaskGuard::drop must release io_owner"
        );

        engine.shutdown().await;
        purge_synthetic_test_torrent_persistence();
    }

    #[tokio::test]
    async fn remove_download_delete_file_true_deletes_disk_files_for_active_torrent_worker() {
        let _torrent_lock = torrent_test_lock().lock().await;
        purge_synthetic_test_torrent_persistence();
        use aether_resolvers::bencode::{bencode, BencodeValue};
        use std::collections::BTreeMap;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("remove_torrent_delete.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.torrent_engine = "native".into();
                s.torrent_seed_ratio = 10.0;
                s.torrent_seed_time_mins = 60;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        // Build a private multi-file `.torrent` whose on-disk files live at
        // `dl_dir/nested_pack/file_a.bin` & `dl_dir/nested_pack/file_b.bin` while `info.name`
        // (and thus `item.filename`) is `"MultiPackDisplayName"`. Because `dl_dir/MultiPackDisplayName`
        // does not exist, ONLY `self.torrents.remove(&gid, true)` deletes the torrent's files on disk!
        let mut f1 = BTreeMap::new();
        f1.insert(b"length".to_vec(), BencodeValue::Int(16384));
        f1.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![
                BencodeValue::Bytes(b"nested_pack".to_vec()),
                BencodeValue::Bytes(b"file_a.bin".to_vec()),
            ]),
        );
        let mut f2 = BTreeMap::new();
        f2.insert(b"length".to_vec(), BencodeValue::Int(16384));
        f2.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![
                BencodeValue::Bytes(b"nested_pack".to_vec()),
                BencodeValue::Bytes(b"file_b.bin".to_vec()),
            ]),
        );
        let mut info = BTreeMap::new();
        info.insert(
            b"files".to_vec(),
            BencodeValue::List(vec![BencodeValue::Dict(f1), BencodeValue::Dict(f2)]),
        );
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(b"MultiPackDisplayName".to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        // Exact SHA-1 hashes of 16 KiB of 0x41 and 16 KiB of 0x42 so librqbit verifies & enters Seeding!
        let piece_a = vec![0x41u8; 16384];
        let piece_b = vec![0x42u8; 16384];
        let mut pieces = Vec::with_capacity(40);
        pieces.extend_from_slice(&[
            125, 182, 123, 172, 238, 236, 179, 164, 32, 191, 55, 167, 190, 202, 74, 69, 24, 95,
            143, 60,
        ]);
        pieces.extend_from_slice(&[
            121, 153, 111, 191, 89, 10, 173, 157, 167, 206, 47, 224, 72, 8, 35, 51, 25, 19, 182,
            240,
        ]);
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw_torrent = bencode(&BencodeValue::Dict(root));
        let expected_gid = parse_torrent_bytes(&raw_torrent)
            .unwrap()
            .info_hash
            .to_ascii_lowercase();

        // Pre-populate the torrent files on disk so the torrent verifies and enters active/seeding.
        let nested_dir = dl_dir.join("nested_pack");
        fs::create_dir_all(&nested_dir).unwrap();
        let file_a = nested_dir.join("file_a.bin");
        let file_b = nested_dir.join("file_b.bin");
        fs::write(&file_a, &piece_a).unwrap();
        fs::write(&file_b, &piece_b).unwrap();

        let mut item = DownloadItem::new(
            format!("magnet:?xt=urn:btih:{expected_gid}"),
            "MultiPackDisplayName".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.engine = "torrent".into();
        item.status = DownloadStatus::Downloading;
        item.resolved_url = format!(
            "torrent_b64:{}",
            base64::engine::general_purpose::STANDARD.encode(&raw_torrent)
        );
        let dl_id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(dl_id.clone(), item);

        let reg = engine.register_worker_task(&dl_id);
        let eng_w = Arc::clone(&engine);
        let id_w = dl_id.clone();
        let worker_handle = tokio::spawn(async move {
            eng_w.run_download_worker(id_w, reg).await;
        });

        // Wait until the active worker persists `torrent_gid` and reaches Seeding.
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let ready = engine.downloads.read().get(&dl_id).is_some_and(|it| {
                !it.torrent_gid.is_empty() && it.status == DownloadStatus::Seeding
            });
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            engine.downloads.read().get(&dl_id).unwrap().torrent_gid,
            expected_gid,
            "worker must persist torrent_gid before remove_download"
        );
        assert_eq!(
            engine.downloads.read().get(&dl_id).unwrap().status,
            DownloadStatus::Seeding,
            "pre-populated multi-file torrent must be actively Seeding"
        );
        assert!(file_a.exists() && file_b.exists());

        // Remove the active/seeding torrent with `delete_file = true`.
        assert!(engine.remove_download(&dl_id, true).await);
        tokio::time::timeout(Duration::from_secs(5), worker_handle)
            .await
            .expect("worker must exit promptly after remove_download")
            .unwrap();

        assert_eq!(
            engine.torrents.poll_stats(&expected_gid).await.unwrap().state,
            "removed",
            "torrent GID must be removed from backend"
        );
        assert!(
            !file_a.exists() && !file_b.exists(),
            "remove_download(id, delete_file = true) MUST pass delete_files = true to torrent backend so on-disk files are deleted"
        );

        engine.shutdown().await;
        purge_synthetic_test_torrent_persistence();
    }

    #[tokio::test]
    async fn superseded_torrent_worker_persists_new_gid_and_concurrent_remove_cleans_up() {
        let _torrent_lock = torrent_test_lock().lock().await;
        purge_synthetic_test_torrent_persistence();
        use aether_resolvers::bencode::{bencode, BencodeValue};
        use std::collections::BTreeMap;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        let settings = engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.torrent_engine = "native".into();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        let make_private_torrent = |name: &str, piece_byte: u8| {
            let mut info = BTreeMap::new();
            info.insert(b"length".to_vec(), BencodeValue::Int(65536));
            info.insert(b"name".to_vec(), BencodeValue::Bytes(name.as_bytes().to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![piece_byte; 80]));
            info.insert(b"private".to_vec(), BencodeValue::Int(1));
            let mut root = BTreeMap::new();
            root.insert(
                b"announce".to_vec(),
                BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
            );
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            let raw = bencode(&BencodeValue::Dict(root));
            let expected_gid = parse_torrent_bytes(&raw)
                .unwrap()
                .info_hash
                .to_ascii_lowercase();
            let resolved_url = format!(
                "torrent_b64:{}",
                base64::engine::general_purpose::STANDARD.encode(&raw)
            );
            (expected_gid, resolved_url)
        };

        // Case 1: Worker #1 holds `io_owner` and is superseded by Worker #2 (`worker_run_ids`
        // bumped) while `add_torrent_bytes` completes -> `it.torrent_gid` MUST still be persisted
        // so subsequent Pause/Remove pauses and removes the active torrent without leaking it.
        let (gid1, resolved1) = make_private_torrent("superseded-gid-1.iso", 0x51);
        let mut item1 = DownloadItem::new(
            format!("magnet:?xt=urn:btih:{gid1}"),
            "superseded-gid-1.iso".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item1.engine = "torrent".into();
        item1.status = DownloadStatus::Downloading;
        item1.resolved_url = resolved1;
        let dl_id1 = item1.id.clone();
        engine.db.upsert_download(&item1, true).unwrap();
        engine.downloads.write().insert(dl_id1.clone(), item1.clone());

        let reg1 = engine.register_worker_task(&dl_id1);
        let guard1 = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dl_id1.clone(),
            reg1.run_id,
            reg1.exit_guard,
        );
        engine.claim_io_owner(&dl_id1, reg1.run_id);

        // Supersede Worker #1 with Worker #2 (bumps `worker_run_ids` and sets `reg1.pause_token`,
        // while Worker #1 still holds `io_owner` behind `prior_exits`).
        let reg2 = engine.register_worker_task(&dl_id1);
        assert!(!engine.is_current_worker(&dl_id1, reg1.run_id));
        assert!(engine.is_current_worker(&dl_id1, reg2.run_id));
        assert!(engine.is_io_owner(&dl_id1, reg1.run_id));
        assert!(!reg1.cancel_token.load(Ordering::Acquire));

        let eng_w2 = Arc::clone(&engine);
        let id_w2 = dl_id1.clone();
        let w2_handle = tokio::spawn(async move {
            eng_w2.run_download_worker(id_w2, reg2).await;
        });

        // User pauses while Worker #2 is waiting on `prior_exits` and Worker #1 finishes adding.
        assert!(engine.pause_download(&dl_id1));

        let res1 = engine
            .execute_torrent_download(
                &dl_id1,
                reg1.run_id,
                &item1,
                &settings,
                &reg1.pause_token,
                &reg1.cancel_token,
                &reg1.pause_notify,
                &reg1.cancel_notify,
            )
            .await;
        assert!(matches!(res1, Err(NetError::Paused)));

        assert_eq!(
            engine.downloads.read().get(&dl_id1).unwrap().torrent_gid,
            gid1,
            "superseded worker holding io_owner MUST persist new_gid in memory"
        );
        let db_gid1 = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_id1)
            .unwrap()
            .torrent_gid;
        assert_eq!(
            db_gid1, gid1,
            "superseded worker holding io_owner MUST persist new_gid in SQLite"
        );

        // Releasing guard1 lets paused Worker #2 pause the persisted torrent GID cleanly.
        drop(guard1);
        tokio::time::timeout(Duration::from_secs(5), w2_handle)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            engine.downloads.read().get(&dl_id1).unwrap().status,
            DownloadStatus::Paused
        );
        assert_eq!(
            engine.torrents.poll_stats(&gid1).await.unwrap().state,
            "paused",
            "persisted new_gid must allow successor pause path to pause backend torrent"
        );
        assert!(engine.remove_download(&dl_id1, true).await);
        assert_eq!(
            engine.torrents.poll_stats(&gid1).await.unwrap().state,
            "removed",
            "remove_download must remove persisted torrent GID with zero orphan leak"
        );

        // Case 2: Item concurrently removed from `self.downloads` while `add_torrent_bytes`
        // completes -> must immediately remove newly created GID and return Cancelled.
        let (gid2, resolved2) = make_private_torrent("concurrent-remove-2.iso", 0x52);
        let mut item2 = DownloadItem::new(
            format!("magnet:?xt=urn:btih:{gid2}"),
            "concurrent-remove-2.iso".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item2.engine = "torrent".into();
        item2.status = DownloadStatus::Downloading;
        item2.resolved_url = resolved2;
        let dl_id2 = item2.id.clone();
        // Intentionally omitted from `engine.downloads` to simulate concurrent removal.
        let pause2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pause_n2 = Arc::new(Notify::new());
        let cancel_n2 = Arc::new(Notify::new());
        let res2 = engine
            .execute_torrent_download(
                &dl_id2,
                9001,
                &item2,
                &settings,
                &pause2,
                &cancel2,
                &pause_n2,
                &cancel_n2,
            )
            .await;
        assert!(
            matches!(res2, Err(NetError::Cancelled)),
            "concurrently removed download must return Cancelled"
        );
        assert_eq!(
            engine.torrents.poll_stats(&gid2).await.unwrap().state,
            "removed",
            "newly added GID for concurrently removed item must be removed from self.torrents"
        );

        // Case 3: Cancelled worker (`cancel_token == true`, item still in `downloads` as in
        // `redownload_item`) must NOT persist `new_gid` and must remove the torrent cleanly.
        let (gid3, resolved3) = make_private_torrent("cancelled-redl-3.iso", 0x53);
        let mut item3 = DownloadItem::new(
            format!("magnet:?xt=urn:btih:{gid3}"),
            "cancelled-redl-3.iso".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item3.engine = "torrent".into();
        item3.status = DownloadStatus::Downloading;
        item3.resolved_url = resolved3;
        let dl_id3 = item3.id.clone();
        engine.db.upsert_download(&item3, true).unwrap();
        engine.downloads.write().insert(dl_id3.clone(), item3.clone());

        let reg3 = engine.register_worker_task(&dl_id3);
        let guard3 = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dl_id3.clone(),
            reg3.run_id,
            reg3.exit_guard,
        );
        engine.claim_io_owner(&dl_id3, reg3.run_id);
        let _ = engine.cancel_all_tasks_for(&dl_id3);
        assert!(reg3.cancel_token.load(Ordering::Acquire));

        let res3 = engine
            .execute_torrent_download(
                &dl_id3,
                reg3.run_id,
                &item3,
                &settings,
                &reg3.pause_token,
                &reg3.cancel_token,
                &reg3.pause_notify,
                &reg3.cancel_notify,
            )
            .await;
        assert!(matches!(res3, Err(NetError::Cancelled)));
        assert!(
            engine
                .downloads
                .read()
                .get(&dl_id3)
                .unwrap()
                .torrent_gid
                .is_empty(),
            "cancelled worker must NOT persist new_gid onto retained item"
        );
        assert_eq!(
            engine.torrents.poll_stats(&gid3).await.unwrap().state,
            "removed",
            "cancelled worker must remove newly created torrent GID from self.torrents"
        );
        drop(guard3);

        engine.shutdown().await;
        purge_synthetic_test_torrent_persistence();
    }

    #[tokio::test]
    async fn always_proxy_blocks_bittorrent_even_with_loopback_torrent_url() {
        use aether_resolvers::bencode::{bencode, BencodeValue};
        use std::collections::BTreeMap;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.proxy_mode = "always_proxy".into();
                s.torrent_engine = "native".into();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(65536));
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"loopback-test.iso".to_vec()));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x77; 80]));
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw = bencode(&BencodeValue::Dict(root));
        let expected_gid = parse_torrent_bytes(&raw)
            .unwrap()
            .info_hash
            .to_ascii_lowercase();

        let mut item = DownloadItem::new(
            "http://127.0.0.1:9117/dl/test.torrent".into(),
            "loopback-test.iso".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.engine = "torrent".into();
        item.status = DownloadStatus::Downloading;
        item.resolved_url = format!(
            "torrent-b64://{}",
            base64::engine::general_purpose::STANDARD.encode(&raw)
        );
        let dl_id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(dl_id.clone(), item);

        let reg = engine.register_worker_task(&dl_id);
        Arc::clone(&engine)
            .run_download_worker(dl_id.clone(), reg)
            .await;

        let final_item = engine.downloads.read().get(&dl_id).unwrap().clone();
        assert_eq!(
            final_item.status,
            DownloadStatus::Failed,
            "always_proxy MUST fail closed for BitTorrent even when orig_url is loopback"
        );
        assert!(
            final_item.error.contains("Always Use Proxy Pool")
                && final_item.error.contains("BitTorrent"),
            "expected Always-Proxy BitTorrent policy error, got: {}",
            final_item.error
        );
        assert!(
            final_item.torrent_gid.is_empty(),
            "blocked BitTorrent item must never persist a torrent_gid"
        );
        assert_eq!(
            engine.torrents.poll_stats(&expected_gid).await.unwrap().state,
            "removed",
            "blocked BitTorrent item must never be launched in self.torrents"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_after_transfer_and_post_extract_preserves_completion_extracted_dir_and_strips_headers() {
        use std::io::{Cursor, Write};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = true;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        let make_zip_bytes = |entry_name: &str, body: &[u8]| {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
                zw.start_file(entry_name, opts).unwrap();
                zw.write_all(body).unwrap();
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };

        let sensitive_headers = || {
            let mut h = HashMap::new();
            h.insert("Cookie".into(), "sid=top-secret".into());
            h.insert("Authorization".into(), "Bearer secret-token".into());
            h.insert("Proxy-Authorization".into(), "Basic c2VjcmV0".into());
            h.insert("Referer".into(), "https://example.com/page".into());
            h
        };

        // 1. Shutdown right after transfer completion (before extraction) on a non-archive file:
        //    MUST finalize as Completed, strip sensitive headers, zero rates, and persist to SQLite.
        let plain_path = dl_dir.join("movie.bin");
        fs::write(&plain_path, b"movie-bytes").unwrap();
        let mut plain_item = DownloadItem::new(
            "https://example.com/movie.bin".into(),
            "movie.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        plain_item.status = DownloadStatus::Downloading;
        plain_item.auto_extract = true;
        plain_item.speed_bps = 12345.0;
        plain_item.upload_bps = 678.0;
        plain_item.eta_seconds = 42;
        plain_item.sha256 = "stale-sha".into();
        plain_item.error = "transient error".into();
        plain_item.extra_headers = sensitive_headers();
        let plain_id = plain_item.id.clone();
        engine.db.upsert_download(&plain_item, true).unwrap();
        engine
            .downloads
            .write()
            .insert(plain_id.clone(), plain_item);

        let reg_plain = engine.register_worker_task(&plain_id);
        let guard_plain = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            plain_id.clone(),
            reg_plain.run_id,
            reg_plain.exit_guard,
        );
        engine.shutting_down.store(true, Ordering::Release);
        reg_plain.cancel_token.store(true, Ordering::Release);
        engine.finalize_transfer_complete_on_shutdown(
            &plain_id,
            reg_plain.run_id,
            Some(&plain_path),
        );

        let mem_plain = engine.downloads.read().get(&plain_id).unwrap().clone();
        assert_eq!(mem_plain.status, DownloadStatus::Completed);
        assert!(mem_plain.completed_at.is_some());
        assert_eq!(mem_plain.speed_bps, 0.0);
        assert_eq!(mem_plain.upload_bps, 0.0);
        assert_eq!(mem_plain.eta_seconds, 0);
        assert!(mem_plain.sha256.is_empty());
        assert!(mem_plain.error.is_empty());
        assert!(!mem_plain.extra_headers.contains_key("Cookie"));
        assert!(!mem_plain.extra_headers.contains_key("Authorization"));
        assert!(!mem_plain.extra_headers.contains_key("Proxy-Authorization"));
        assert_eq!(
            mem_plain.extra_headers.get("Referer").map(String::as_str),
            Some("https://example.com/page")
        );
        let db_plain = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == plain_id)
            .unwrap();
        assert_eq!(db_plain.status, DownloadStatus::Completed);
        assert!(db_plain.completed_at.is_some());
        assert!(!db_plain.extra_headers.contains_key("Cookie"));
        drop(guard_plain);

        // 2. Shutdown right after transfer completion on an auto-extract directory containing a
        //    top-level extractable archive: MUST persist Extracting (for startup recovery) with
        //    sensitive headers stripped!
        let dir_pack = dl_dir.join("torrent_pack");
        fs::create_dir_all(&dir_pack).unwrap();
        fs::write(
            dir_pack.join("inner.zip"),
            make_zip_bytes("readme.txt", b"hello"),
        )
        .unwrap();
        let mut dir_item = DownloadItem::new(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567".into(),
            "torrent_pack".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        dir_item.status = DownloadStatus::Downloading;
        dir_item.auto_extract = true;
        dir_item.extra_headers = sensitive_headers();
        let dir_id = dir_item.id.clone();
        engine.db.upsert_download(&dir_item, true).unwrap();
        engine.downloads.write().insert(dir_id.clone(), dir_item);
        let reg_dir = engine.register_worker_task(&dir_id);
        let guard_dir = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dir_id.clone(),
            reg_dir.run_id,
            reg_dir.exit_guard,
        );
        engine.finalize_transfer_complete_on_shutdown(
            &dir_id,
            reg_dir.run_id,
            Some(&dir_pack),
        );
        let db_dir = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dir_id)
            .unwrap();
        assert_eq!(db_dir.status, DownloadStatus::Extracting);
        assert!(db_dir.completed_at.is_none());
        assert!(!db_dir.extra_headers.contains_key("Cookie"));
        drop(guard_dir);

        // 3. Shutdown (BOTH `shutting_down = true` AND `cancel_token = true`) AFTER
        //    `maybe_extract_completed` succeeded with `extracted_dir` and held `set_guard`:
        //    MUST finalize as `Completed`, preserve `extracted_dir`, release `extracting_sets`,
        //    strip sensitive headers, and persist to SQLite without emitting notifications!
        engine.shutting_down.store(false, Ordering::Release);
        let zip_path = dl_dir.join("bundle.zip");
        fs::write(&zip_path, make_zip_bytes("payload.txt", b"extracted-ok")).unwrap();
        let mut zip_item = DownloadItem::new(
            "https://example.com/bundle.zip".into(),
            "bundle.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        zip_item.status = DownloadStatus::Downloading;
        zip_item.auto_extract = true;
        zip_item.extra_headers = sensitive_headers();
        let zip_id = zip_item.id.clone();
        engine.db.upsert_download(&zip_item, true).unwrap();
        engine.downloads.write().insert(zip_id.clone(), zip_item);

        let reg_zip = engine.register_worker_task(&zip_id);
        let guard_zip = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            zip_id.clone(),
            reg_zip.run_id,
            reg_zip.exit_guard,
        );
        let mut extract_outcome = engine
            .maybe_extract_completed(&zip_id, reg_zip.run_id, &zip_path, &reg_zip.cancel_token)
            .await
            .expect("maybe_extract_completed must succeed");
        assert!(
            !extract_outcome.extracted_dir.is_empty(),
            "expected non-empty extracted_dir"
        );
        assert!(!extract_outcome.skipped_for_shutdown);
        assert!(
            !engine.extracting_sets.lock().is_empty(),
            "set_guard should remain held until post-extract commit"
        );

        // Re-inject a sensitive header to prove `finalize_post_extract_step` strips headers too.
        engine
            .downloads
            .write()
            .get_mut(&zip_id)
            .unwrap()
            .extra_headers
            .insert("Cookie".into(), "late=secret".into());

        // Simulate `AetherEngine::shutdown()` setting BOTH `shutting_down` and `cancel_token`.
        engine.shutting_down.store(true, Ordering::Release);
        reg_zip.cancel_token.store(true, Ordering::Release);

        let expected_ext_dir = extract_outcome.extracted_dir.clone();
        let decision = engine.finalize_post_extract_step(
            &zip_id,
            reg_zip.run_id,
            &reg_zip.cancel_token,
            &mut extract_outcome,
        );
        assert!(matches!(decision, PostExtractDecision::DoneSilent));
        assert!(
            engine.extracting_sets.lock().is_empty(),
            "shutdown post-extract commit must release extracting_sets"
        );

        let mem_zip = engine.downloads.read().get(&zip_id).unwrap().clone();
        assert_eq!(mem_zip.status, DownloadStatus::Completed);
        assert!(mem_zip.completed_at.is_some());
        assert_eq!(mem_zip.extracted_dir, expected_ext_dir);
        assert!(!mem_zip.extra_headers.contains_key("Cookie"));
        assert!(!mem_zip.extra_headers.contains_key("Authorization"));

        let db_zip = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == zip_id)
            .unwrap();
        assert_eq!(db_zip.status, DownloadStatus::Completed);
        assert!(db_zip.completed_at.is_some());
        assert_eq!(db_zip.extracted_dir, expected_ext_dir);
        assert!(!db_zip.extra_headers.contains_key("Cookie"));
        drop(guard_zip);

        // 4. `maybe_extract_completed` called after `shutting_down = true` on an `auto_extract`
        //    archive sets `skipped_for_shutdown = true`, so `finalize_post_extract_step` persists
        //    `DownloadStatus::Extracting` for startup crash-recovery!
        let skipped_zip = dl_dir.join("skipped_on_sd.zip");
        fs::write(&skipped_zip, make_zip_bytes("a.txt", b"123")).unwrap();
        let mut sd_item = DownloadItem::new(
            "https://example.com/skipped_on_sd.zip".into(),
            "skipped_on_sd.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        sd_item.status = DownloadStatus::Downloading;
        sd_item.auto_extract = true;
        sd_item.extra_headers = sensitive_headers();
        let sd_id = sd_item.id.clone();
        engine.db.upsert_download(&sd_item, true).unwrap();
        engine.downloads.write().insert(sd_id.clone(), sd_item);
        let reg_sd = engine.register_worker_task(&sd_id);
        let guard_sd = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            sd_id.clone(),
            reg_sd.run_id,
            reg_sd.exit_guard,
        );
        reg_sd.cancel_token.store(true, Ordering::Release);
        let mut sd_outcome = engine
            .maybe_extract_completed(&sd_id, reg_sd.run_id, &skipped_zip, &reg_sd.cancel_token)
            .await
            .expect("maybe_extract_completed returns Ok with skipped_for_shutdown=true");
        assert!(sd_outcome.skipped_for_shutdown);
        let sd_dec = engine.finalize_post_extract_step(
            &sd_id,
            reg_sd.run_id,
            &reg_sd.cancel_token,
            &mut sd_outcome,
        );
        assert!(matches!(sd_dec, PostExtractDecision::DoneSilent));
        let db_sd = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == sd_id)
            .unwrap();
        assert_eq!(db_sd.status, DownloadStatus::Extracting);
        assert!(db_sd.completed_at.is_none());
        assert!(!db_sd.extra_headers.contains_key("Cookie"));
        drop(guard_sd);

        // 5. Non-shutdown cancel (`shutting_down = false`, `cancel_token = true`) still returns
        //    `PostExtractDecision::Cancelled` cleanly.
        engine.shutting_down.store(false, Ordering::Release);
        let cancel_tok = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut empty_out = ExtractOutcome::empty(Arc::clone(&engine.extracting_sets));
        assert!(matches!(
            engine.finalize_post_extract_step(&zip_id, 1, &cancel_tok, &mut empty_out),
            PostExtractDecision::Cancelled
        ));

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn run_download_worker_pauses_instead_of_discarding_cancelled_during_graceful_shutdown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        // Case A: In-flight HTTP worker interrupted by graceful `shutdown()` (which sets BOTH
        // `shutting_down = true` and `cancel_token = true`, causing `download_http` to return
        // `Err(NetError::Cancelled)`). `run_download_worker` MUST route it to the `Paused` arm
        // and persist `DownloadStatus::Paused` in memory & SQLite (never leaving `Downloading`).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sent_tx, sent_rx) = tokio::sync::oneshot::channel::<()>();
        let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut req_buf = [0u8; 2048];
            let _ = sock.read(&mut req_buf).await;
            let total = 20 * 1024 * 1024usize;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nAccept-Ranges: bytes\r\nContent-Type: application/octet-stream\r\n\r\n"
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(&vec![0x5Au8; 16 * 1024]).await;
            let _ = sock.flush().await;
            let _ = sent_tx.send(());
            let _ = close_rx.await;
        });

        let eng_a = AetherEngine::open(&dir.path().join("http_sd.db")).unwrap();
        eng_a
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.chunks_per_download = 1;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        let mut http_item = DownloadItem::new(
            format!("http://127.0.0.1:{port}/stream.bin"),
            "stream.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        http_item.engine = "http".into();
        http_item.status = DownloadStatus::Downloading;
        let http_id = http_item.id.clone();
        eng_a.db.upsert_download(&http_item, true).unwrap();
        eng_a.downloads.write().insert(http_id.clone(), http_item);

        let reg_a = eng_a.register_worker_task(&http_id);
        let eng_a_w = Arc::clone(&eng_a);
        let http_id_w = http_id.clone();
        let worker_a = tokio::spawn(async move {
            eng_a_w.run_download_worker(http_id_w, reg_a).await;
        });

        tokio::time::timeout(Duration::from_secs(5), sent_rx)
            .await
            .expect("timed out waiting for HTTP worker to connect")
            .unwrap();

        // Trigger graceful shutdown while HTTP stream is actively downloading.
        eng_a.shutdown().await;
        let _ = close_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), worker_a)
            .await
            .expect("worker_a should exit promptly on shutdown")
            .unwrap();
        let _ = server.await;

        assert_eq!(
            eng_a.downloads.read().get(&http_id).unwrap().status,
            DownloadStatus::Paused,
            "graceful shutdown must transition in-flight worker to Paused, not leave Downloading"
        );
        let db_http = eng_a
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == http_id)
            .unwrap();
        assert_eq!(
            db_http.status,
            DownloadStatus::Paused,
            "SQLite must persist Paused status on graceful shutdown"
        );

        // Case B: Pre-loop `run_download_worker` with BOTH `shutting_down = true` AND
        // `cancel_token = true` while worker still owns `worker_run_ids` -> MUST map to Paused.
        let eng_b = AetherEngine::open(&dir.path().join("preloop_sd.db")).unwrap();
        let mut pre_item = DownloadItem::new(
            "https://example.com/preloop.bin".into(),
            "preloop.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        pre_item.status = DownloadStatus::Downloading;
        let pre_id = pre_item.id.clone();
        eng_b.db.upsert_download(&pre_item, true).unwrap();
        eng_b.downloads.write().insert(pre_id.clone(), pre_item);
        let reg_b = eng_b.register_worker_task(&pre_id);
        eng_b.shutting_down.store(true, Ordering::Release);
        reg_b.cancel_token.store(true, Ordering::Release);
        Arc::clone(&eng_b).run_download_worker(pre_id.clone(), reg_b).await;
        assert_eq!(
            eng_b.downloads.read().get(&pre_id).unwrap().status,
            DownloadStatus::Paused
        );
        let db_pre = eng_b
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == pre_id)
            .unwrap();
        assert_eq!(db_pre.status, DownloadStatus::Paused);

        // Case C: Explicit non-shutdown cancellation (`shutting_down = false`, `cancel_all_tasks_for`)
        // MUST NOT overwrite status with `Paused` (e.g. `redownload_item` leaves it `Queued`).
        eng_b.shutting_down.store(false, Ordering::Release);
        let mut cancel_item = DownloadItem::new(
            "https://example.com/cancelled.bin".into(),
            "cancelled.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        cancel_item.status = DownloadStatus::Queued;
        let cancel_id = cancel_item.id.clone();
        eng_b.db.upsert_download(&cancel_item, true).unwrap();
        eng_b.downloads.write().insert(cancel_id.clone(), cancel_item);
        let reg_c = eng_b.register_worker_task(&cancel_id);
        let _ = eng_b.cancel_all_tasks_for(&cancel_id);
        Arc::clone(&eng_b)
            .run_download_worker(cancel_id.clone(), reg_c)
            .await;
        assert_eq!(
            eng_b.downloads.read().get(&cancel_id).unwrap().status,
            DownloadStatus::Queued
        );
        eng_b.shutdown().await;
    }

    #[tokio::test]
    async fn torrent_shutdown_preserves_gid_and_pauses_never_removes() {
        let _torrent_lock = torrent_test_lock().lock().await;
        purge_synthetic_test_torrent_persistence();
        use aether_resolvers::bencode::{bencode, BencodeValue};
        use std::collections::BTreeMap;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("torrent_sd.db")).unwrap();
        let settings = engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.torrent_engine = "native".into();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        let make_private_torrent = |name: &str, piece_byte: u8| {
            let mut info = BTreeMap::new();
            info.insert(b"length".to_vec(), BencodeValue::Int(65536));
            info.insert(b"name".to_vec(), BencodeValue::Bytes(name.as_bytes().to_vec()));
            info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
            info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![piece_byte; 80]));
            info.insert(b"private".to_vec(), BencodeValue::Int(1));
            let mut root = BTreeMap::new();
            root.insert(
                b"announce".to_vec(),
                BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
            );
            root.insert(b"info".to_vec(), BencodeValue::Dict(info));
            let raw = bencode(&BencodeValue::Dict(root));
            let expected_gid = parse_torrent_bytes(&raw)
                .unwrap()
                .info_hash
                .to_ascii_lowercase();
            let resolved_url = format!(
                "torrent_b64:{}",
                base64::engine::general_purpose::STANDARD.encode(&raw)
            );
            (raw, expected_gid, resolved_url)
        };

        // Case A: Graceful `shutdown()` arrives while `add_torrent_bytes` is in flight
        // (`shutting_down = true` AND `cancel_token = true`). `execute_torrent_download` MUST:
        // 1) persist `it.torrent_gid = expected_gid` in memory & SQLite,
        // 2) pause the torrent in `self.torrents` (NEVER remove it),
        // 3) return `Err(NetError::Paused)`.
        let (_raw1, gid1, resolved1) = make_private_torrent("sd-persist-gid.iso", 0x61);
        let mut item1 = DownloadItem::new(
            format!("magnet:?xt=urn:btih:{gid1}"),
            "sd-persist-gid.iso".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item1.engine = "torrent".into();
        item1.status = DownloadStatus::Downloading;
        item1.resolved_url = resolved1;
        let dl_id1 = item1.id.clone();
        engine.db.upsert_download(&item1, true).unwrap();
        engine.downloads.write().insert(dl_id1.clone(), item1.clone());

        let reg1 = engine.register_worker_task(&dl_id1);
        let guard1 = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dl_id1.clone(),
            reg1.run_id,
            reg1.exit_guard,
        );
        engine.claim_io_owner(&dl_id1, reg1.run_id);

        engine.shutting_down.store(true, Ordering::Release);
        reg1.cancel_token.store(true, Ordering::Release);

        let res1 = engine
            .execute_torrent_download(
                &dl_id1,
                reg1.run_id,
                &item1,
                &settings,
                &reg1.pause_token,
                &reg1.cancel_token,
                &reg1.pause_notify,
                &reg1.cancel_notify,
            )
            .await;
        assert!(
            matches!(res1, Err(NetError::Paused)),
            "graceful shutdown in execute_torrent_download must return Paused, not Cancelled"
        );
        assert_eq!(
            engine.downloads.read().get(&dl_id1).unwrap().torrent_gid,
            gid1,
            "torrent_gid must be persisted in memory even when shutdown fires during add_torrent"
        );
        let db_gid1 = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_id1)
            .unwrap()
            .torrent_gid;
        assert_eq!(
            db_gid1, gid1,
            "torrent_gid must be persisted in SQLite even when shutdown fires during add_torrent"
        );
        assert_eq!(
            engine.torrents.poll_stats(&gid1).await.unwrap().state,
            "paused",
            "graceful shutdown must PAUSE the torrent, NEVER remove it"
        );
        drop(guard1);

        // Case B: `run_download_worker` on an active torrent when `shutting_down = true` AND
        // `cancel_token = true` pauses the torrent and marks item `Paused` in memory & SQLite.
        let (raw2, gid2, _resolved2) = make_private_torrent("sd-worker-pause.iso", 0x62);
        let (added_gid2, _) = engine
            .torrents
            .add_torrent_bytes(&raw2, &dl_dir, &settings)
            .await
            .unwrap();
        assert_eq!(added_gid2, gid2);
        let mut item2 = DownloadItem::new(
            format!("magnet:?xt=urn:btih:{gid2}"),
            "sd-worker-pause.iso".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item2.engine = "torrent".into();
        item2.status = DownloadStatus::Downloading;
        item2.torrent_gid = gid2.clone();
        let dl_id2 = item2.id.clone();
        engine.db.upsert_download(&item2, true).unwrap();
        engine.downloads.write().insert(dl_id2.clone(), item2);

        let reg2 = engine.register_worker_task(&dl_id2);
        reg2.cancel_token.store(true, Ordering::Release);
        Arc::clone(&engine)
            .run_download_worker(dl_id2.clone(), reg2)
            .await;

        assert_eq!(
            engine.torrents.poll_stats(&gid2).await.unwrap().state,
            "paused",
            "run_download_worker must pause existing torrent GID on graceful shutdown, never remove it"
        );
        assert_eq!(
            engine.downloads.read().get(&dl_id2).unwrap().status,
            DownloadStatus::Paused
        );
        let db_item2 = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_id2)
            .unwrap();
        assert_eq!(db_item2.status, DownloadStatus::Paused);
        assert_eq!(db_item2.torrent_gid, gid2);

        let _ = engine.torrents.remove(&gid1, false).await;
        let _ = engine.torrents.remove(&gid2, false).await;
        engine.shutting_down.store(false, Ordering::Release);
        engine.shutdown().await;
        purge_synthetic_test_torrent_persistence();
    }

    #[tokio::test]
    async fn worker_error_and_proxy_transport_preserve_paused_never_quarantine_or_emit_on_shutdown()
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        // 1. Direct guard checks on `mark_item_failed_if_current`, `mark_item_paused_if_current`,
        //    and `pause_item_on_quota`:
        //    - `mark_item_failed_if_current` must NOT clobber `Paused` items.
        //    - During `shutting_down`, `mark_item_failed_if_current` persists `Paused` (never
        //      `Failed`), skips `Extracting`, and suppresses `DownloadsUpdated`.
        //    - During `shutting_down`, `mark_item_paused_if_current` and `pause_item_on_quota`
        //      also suppress `DownloadsUpdated`.
        let eng = AetherEngine::open(&dir.path().join("guards.db")).unwrap();
        eng.update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();
        let mut ev_rx = eng.subscribe();

        let mut paused_item = DownloadItem::new(
            "https://example.com/paused.bin".into(),
            "paused.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        paused_item.status = DownloadStatus::Paused;
        paused_item.error = "keep paused note".into();
        let paused_id = paused_item.id.clone();
        eng.db.upsert_download(&paused_item, true).unwrap();
        eng.downloads.write().insert(paused_id.clone(), paused_item);
        let reg_p = eng.register_worker_task(&paused_id);
        while ev_rx.try_recv().is_ok() {}

        eng.mark_item_failed_if_current(&paused_id, reg_p.run_id, "late transport error");
        {
            let map = eng.downloads.read();
            let it = map.get(&paused_id).unwrap();
            assert_eq!(it.status, DownloadStatus::Paused);
            assert_eq!(it.error, "keep paused note");
        }
        assert!(
            ev_rx.try_recv().is_err(),
            "skipping Paused in mark_item_failed_if_current must not emit DownloadsUpdated"
        );
        drop(ActiveTaskGuard::worker(
            Arc::clone(&eng),
            paused_id.clone(),
            reg_p.run_id,
            reg_p.exit_guard,
        ));

        // Shutdown behavior on Downloading & Extracting items:
        eng.shutting_down.store(true, Ordering::Release);

        let mut sd_fail_item = DownloadItem::new(
            "https://example.com/sd_fail.bin".into(),
            "sd_fail.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        sd_fail_item.status = DownloadStatus::Downloading;
        sd_fail_item.speed_bps = 50_000.0;
        sd_fail_item.upload_bps = 12_000.0;
        sd_fail_item.eta_seconds = 42;
        let sd_fail_id = sd_fail_item.id.clone();
        eng.db.upsert_download(&sd_fail_item, true).unwrap();
        eng.downloads
            .write()
            .insert(sd_fail_id.clone(), sd_fail_item);
        let reg_sf = eng.register_worker_task(&sd_fail_id);
        while ev_rx.try_recv().is_ok() {}

        eng.mark_item_failed_if_current(&sd_fail_id, reg_sf.run_id, "connection reset");
        {
            let map = eng.downloads.read();
            let it = map.get(&sd_fail_id).unwrap();
            assert_eq!(it.status, DownloadStatus::Paused);
            assert_eq!(it.speed_bps, 0.0);
            assert_eq!(it.upload_bps, 0.0);
            assert_eq!(it.eta_seconds, 0);
            assert!(it.error.is_empty());
        }
        let db_sf = eng
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == sd_fail_id)
            .unwrap();
        assert_eq!(db_sf.status, DownloadStatus::Paused);
        assert!(db_sf.error.is_empty());
        assert!(
            ev_rx.try_recv().is_err(),
            "mark_item_failed_if_current must suppress DownloadsUpdated during shutdown"
        );
        drop(ActiveTaskGuard::worker(
            Arc::clone(&eng),
            sd_fail_id.clone(),
            reg_sf.run_id,
            reg_sf.exit_guard,
        ));

        let mut sd_ext_item = DownloadItem::new(
            "https://example.com/sd_ext.zip".into(),
            "sd_ext.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        sd_ext_item.status = DownloadStatus::Extracting;
        let sd_ext_id = sd_ext_item.id.clone();
        eng.db.upsert_download(&sd_ext_item, true).unwrap();
        eng.downloads
            .write()
            .insert(sd_ext_id.clone(), sd_ext_item);
        let reg_se = eng.register_worker_task(&sd_ext_id);
        eng.mark_item_failed_if_current(&sd_ext_id, reg_se.run_id, "shutdown interrupted");
        assert_eq!(
            eng.downloads.read().get(&sd_ext_id).unwrap().status,
            DownloadStatus::Extracting
        );
        assert!(ev_rx.try_recv().is_err());
        drop(ActiveTaskGuard::worker(
            Arc::clone(&eng),
            sd_ext_id.clone(),
            reg_se.run_id,
            reg_se.exit_guard,
        ));

        // `mark_item_paused_if_current` and `pause_item_on_quota` suppress emits on shutdown:
        for (idx, use_quota) in [false, true].into_iter().enumerate() {
            let mut it = DownloadItem::new(
                format!("https://example.com/sd_pause_{idx}.bin"),
                format!("sd_pause_{idx}.bin"),
                dl_dir.to_string_lossy().into_owned(),
            );
            it.status = DownloadStatus::Downloading;
            let did = it.id.clone();
            eng.db.upsert_download(&it, true).unwrap();
            eng.downloads.write().insert(did.clone(), it);
            let reg_x = eng.register_worker_task(&did);
            while ev_rx.try_recv().is_ok() {}
            if use_quota {
                eng.pause_item_on_quota(&did, reg_x.run_id, "example", unix_now_f64() + 60.0, "quota");
            } else {
                eng.mark_item_paused_if_current(&did, reg_x.run_id);
            }
            assert_eq!(
                eng.downloads.read().get(&did).unwrap().status,
                DownloadStatus::Paused
            );
            assert!(
                ev_rx.try_recv().is_err(),
                "pause helper (use_quota={use_quota}) must suppress DownloadsUpdated during shutdown"
            );
            drop(ActiveTaskGuard::worker(
                Arc::clone(&eng),
                did,
                reg_x.run_id,
                reg_x.exit_guard,
            ));
        }

        eng.shutting_down.store(false, Ordering::Release);
        eng.shutdown().await;

        // 2. `run_download_worker` receiving a non-cancel HTTP error (`404 Not Found`) AFTER
        //    `pause_token` or `shutting_down` is set MUST normalize to `Paused` and NEVER clobber
        //    status to `Failed` or pollute `error`.
        for (idx, trigger_shutdown) in [false, true].into_iter().enumerate() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (conn_tx, conn_rx) = tokio::sync::oneshot::channel::<()>();
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(async move {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = conn_tx.send(());
                let _ = reply_rx.await;
                let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });

            let eng_http = AetherEngine::open(&dir.path().join(format!("http_err_{idx}.db"))).unwrap();
            eng_http
                .update_settings(|s| {
                    s.download_dir = dl_dir.to_string_lossy().into_owned();
                    s.chunks_per_download = 1;
                    s.notifications = false;
                    s.auto_discover_local_proxies = false;
                })
                .unwrap();
            let mut rx_http = eng_http.subscribe();

            let mut item = DownloadItem::new(
                format!("http://127.0.0.1:{port}/err_{idx}.bin"),
                format!("err_{idx}.bin"),
                dl_dir.to_string_lossy().into_owned(),
            );
            item.engine = "http".into();
            item.status = DownloadStatus::Downloading;
            let did = item.id.clone();
            eng_http.db.upsert_download(&item, true).unwrap();
            eng_http.downloads.write().insert(did.clone(), item);

            let reg = eng_http.register_worker_task(&did);
            let eng_w = Arc::clone(&eng_http);
            let did_w = did.clone();
            let worker = tokio::spawn(async move {
                eng_w.run_download_worker(did_w, reg).await;
            });

            tokio::time::timeout(Duration::from_secs(5), conn_rx)
                .await
                .expect("worker should connect to mock HTTP server")
                .unwrap();

            if trigger_shutdown {
                while rx_http.try_recv().is_ok() {}
                eng_http.shutting_down.store(true, Ordering::Release);
            } else {
                assert!(eng_http.pause_download(&did));
            }
            let _ = reply_tx.send(());

            tokio::time::timeout(Duration::from_secs(5), worker)
                .await
                .expect("worker should exit promptly")
                .unwrap();
            let _ = server.await;

            {
                let map = eng_http.downloads.read();
                let it = map.get(&did).unwrap();
                assert_eq!(
                    it.status,
                    DownloadStatus::Paused,
                    "worker error after pause/shutdown (shutdown={trigger_shutdown}) must preserve Paused"
                );
                assert!(
                    it.error.is_empty(),
                    "worker error after pause/shutdown must not pollute error: {:?}",
                    it.error
                );
            }
            let db_row = eng_http
                .db
                .load_downloads()
                .unwrap()
                .into_iter()
                .find(|d| d.id == did)
                .unwrap();
            assert_eq!(db_row.status, DownloadStatus::Paused);
            assert!(db_row.error.is_empty());
            if trigger_shutdown {
                assert!(
                    rx_http.try_recv().is_err(),
                    "shutdown worker error must suppress DownloadsUpdated"
                );
            }

            eng_http.shutting_down.store(false, Ordering::Release);
            eng_http.shutdown().await;
        }

        // 3. `run_download_worker` receiving `NetError::ProxyTransport` (proxied HTTP 407) after
        //    `pause_token` OR `shutting_down` is set MUST preserve `Paused`, NEVER mark or
        //    quarantine the proxy, and NEVER emit `ProxiesUpdated` (or `DownloadsUpdated` on shutdown).
        for (idx, trigger_shutdown) in [false, true].into_iter().enumerate() {
            let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_port = proxy_listener.local_addr().unwrap().port();
            let (conn_tx, conn_rx) = tokio::sync::oneshot::channel::<()>();
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<()>();
            let proxy_server = tokio::spawn(async move {
                let Ok((mut sock, _)) = proxy_listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = conn_tx.send(());
                let _ = reply_rx.await;
                let resp = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });

            let eng_px =
                AetherEngine::open(&dir.path().join(format!("proxy_err_{idx}.db"))).unwrap();
            eng_px
                .update_settings(|s| {
                    s.download_dir = dl_dir.to_string_lossy().into_owned();
                    s.proxy_mode = "always_proxy".into();
                    s.chunks_per_download = 1;
                    s.notifications = false;
                    s.auto_discover_local_proxies = false;
                })
                .unwrap();
            let added = eng_px
                .proxies
                .add_proxies_from_text(&format!("http://127.0.0.1:{proxy_port}"))
                .unwrap();
            assert_eq!(added.len(), 1);
            let mut rx_px = eng_px.subscribe();

            let mut item = DownloadItem::new(
                format!("http://example.invalid/proxy_payload_{idx}.bin"),
                format!("proxy_payload_{idx}.bin"),
                dl_dir.to_string_lossy().into_owned(),
            );
            item.engine = "http".into();
            item.status = DownloadStatus::Downloading;
            let did = item.id.clone();
            eng_px.db.upsert_download(&item, true).unwrap();
            eng_px.downloads.write().insert(did.clone(), item);

            let reg = eng_px.register_worker_task(&did);
            let eng_w = Arc::clone(&eng_px);
            let did_w = did.clone();
            let worker = tokio::spawn(async move {
                eng_w.run_download_worker(did_w, reg).await;
            });

            tokio::time::timeout(Duration::from_secs(5), conn_rx)
                .await
                .expect("worker should connect to mock HTTP proxy")
                .unwrap();

            if trigger_shutdown {
                while rx_px.try_recv().is_ok() {}
                eng_px.shutting_down.store(true, Ordering::Release);
            } else {
                assert!(eng_px.pause_download(&did));
                while rx_px.try_recv().is_ok() {}
            }
            let _ = reply_tx.send(());

            tokio::time::timeout(Duration::from_secs(5), worker)
                .await
                .expect("proxied worker should exit promptly")
                .unwrap();
            let _ = proxy_server.await;

            // Download must remain Paused (never Failed) in memory and SQLite
            {
                let map = eng_px.downloads.read();
                let it = map.get(&did).unwrap();
                assert_eq!(
                    it.status,
                    DownloadStatus::Paused,
                    "ProxyTransport during pause/shutdown (shutdown={trigger_shutdown}) must preserve Paused"
                );
                assert!(it.error.is_empty());
            }
            let db_row = eng_px
                .db
                .load_downloads()
                .unwrap()
                .into_iter()
                .find(|d| d.id == did)
                .unwrap();
            assert_eq!(db_row.status, DownloadStatus::Paused);
            assert!(db_row.error.is_empty());

            // Proxy must NEVER be marked failed or quarantined!
            let ui_proxies = eng_px.proxies.get_ui_list();
            assert_eq!(ui_proxies.len(), 1);
            assert!(
                !ui_proxies[0].quarantined,
                "proxy must not be quarantined on stop/shutdown"
            );
            assert!(
                ui_proxies[0].last_error.is_empty(),
                "proxy must not record failure error on stop/shutdown: {:?}",
                ui_proxies[0].last_error
            );
            assert!(ui_proxies[0].healthy);

            while let Ok(ev) = rx_px.try_recv() {
                assert!(
                    !matches!(ev, EngineEvent::ProxiesUpdated { .. }),
                    "ProxyTransport on stop/shutdown must not emit ProxiesUpdated"
                );
                if trigger_shutdown {
                    assert!(
                        !matches!(ev, EngineEvent::DownloadsUpdated(_)),
                        "ProxyTransport on shutdown must not emit DownloadsUpdated"
                    );
                }
            }

            eng_px.shutting_down.store(false, Ordering::Release);
            eng_px.shutdown().await;
        }
    }

    #[tokio::test]
    async fn trigger_worker_reconnect_honors_pause_token_and_skips_quota_pause_on_stop() {
        use aether_core::models::ChunkState;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        // 1. `pause_token` already set at entry -> `trigger_worker_reconnect` returns `false`
        //    immediately without executing the reconnect command, mutating item, or emitting toasts.
        let eng = AetherEngine::open(&dir.path().join("reconn_immediate.db")).unwrap();
        let marker1 = dir.path().join("reconnect_ran_1.txt");
        let cmd1 = format!("echo ran > \"{}\"", marker1.display());
        eng.update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.reconnect_enabled = true;
            s.reconnect_wait_for_active = false;
            s.reconnect_command = cmd1.clone();
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();
        let settings1 = eng.settings.read().clone();
        let mut ev_rx = eng.subscribe();

        let mut item1 = DownloadItem::new(
            "https://rapidgator.net/file/reconn_imm.bin".into(),
            "reconn_imm.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item1.engine = "http".into();
        item1.status = DownloadStatus::Downloading;
        item1.resolved_url = "https://cdn.rapidgator.net/direct/reconn_imm.bin".into();
        item1.downloaded_bytes = 1234;
        item1.chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 4095,
            current: 1234,
        }];
        let did1 = item1.id.clone();
        eng.db.upsert_download(&item1, true).unwrap();
        eng.downloads.write().insert(did1.clone(), item1);

        let reg1 = eng.register_worker_task(&did1);
        let guard1 =
            ActiveTaskGuard::worker(Arc::clone(&eng), did1.clone(), reg1.run_id, reg1.exit_guard);
        reg1.pause_token.store(true, Ordering::Release);
        while ev_rx.try_recv().is_ok() {}

        let mut tried1: HashSet<String> = ["direct".to_string()].into_iter().collect();
        let started1 = Instant::now();
        let ok1 = eng
            .trigger_worker_reconnect(
                &did1,
                reg1.run_id,
                &settings1,
                "rapidgator",
                "https://rapidgator.net/file/reconn_imm.bin",
                false,
                false,
                &mut tried1,
                &reg1.pause_token,
                &reg1.cancel_token,
                &reg1.pause_notify,
                &reg1.cancel_notify,
            )
            .await;
        assert!(!ok1, "trigger_worker_reconnect must return false when pause_token is set");
        assert!(
            started1.elapsed() < Duration::from_secs(1),
            "pre-paused trigger_worker_reconnect must return immediately"
        );
        assert!(
            !marker1.exists(),
            "reconnect command must never execute when pause_token is set"
        );
        assert!(
            tried1.contains("direct"),
            "tried_routes must remain untouched when paused"
        );
        {
            let map = eng.downloads.read();
            let it = map.get(&did1).unwrap();
            assert_eq!(
                it.resolved_url,
                "https://cdn.rapidgator.net/direct/reconn_imm.bin"
            );
            assert_eq!(it.downloaded_bytes, 1234);
            assert_eq!(it.chunks.len(), 1);
        }
        while let Ok(ev) = ev_rx.try_recv() {
            assert!(
                !matches!(ev, EngineEvent::Toast { .. }),
                "pre-paused trigger_worker_reconnect must not emit a toast: {ev:?}"
            );
        }
        drop(guard1);

        // 2. `pause_token` fired while `trigger_worker_reconnect` is waiting inside `try_reconnect`
        //    (blocked on `reconnect_wait_for_active` with an active sibling) aborts promptly!
        let marker2 = dir.path().join("reconnect_ran_2.txt");
        let cmd2 = format!("echo ran > \"{}\"", marker2.display());
        eng.update_settings(|s| {
            s.reconnect_enabled = true;
            s.reconnect_wait_for_active = true;
            s.reconnect_command = cmd2.clone();
        })
        .unwrap();
        let settings2 = eng.settings.read().clone();

        let mut blocker = DownloadItem::new(
            "https://example.com/active_sibling.bin".into(),
            "active_sibling.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        blocker.engine = "http".into();
        blocker.status = DownloadStatus::Downloading;
        blocker.supports_range = false;
        let blocker_id = blocker.id.clone();
        eng.db.upsert_download(&blocker, true).unwrap();
        eng.downloads.write().insert(blocker_id.clone(), blocker);
        let reg_blk = eng.register_worker_task(&blocker_id);
        let guard_blk = ActiveTaskGuard::worker(
            Arc::clone(&eng),
            blocker_id.clone(),
            reg_blk.run_id,
            reg_blk.exit_guard,
        );

        let mut item2 = DownloadItem::new(
            "https://rapidgator.net/file/reconn_wait.bin".into(),
            "reconn_wait.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item2.engine = "http".into();
        item2.status = DownloadStatus::Downloading;
        item2.resolved_url = "https://cdn.rapidgator.net/direct/reconn_wait.bin".into();
        item2.downloaded_bytes = 2048;
        let did2 = item2.id.clone();
        eng.db.upsert_download(&item2, true).unwrap();
        eng.downloads.write().insert(did2.clone(), item2);
        let reg2 = eng.register_worker_task(&did2);
        let pause2 = Arc::clone(&reg2.pause_token);
        let cancel2 = Arc::clone(&reg2.cancel_token);
        let pause_n2 = Arc::clone(&reg2.pause_notify);
        let cancel_n2 = Arc::clone(&reg2.cancel_notify);
        let run2 = reg2.run_id;
        let guard2 = ActiveTaskGuard::worker(Arc::clone(&eng), did2.clone(), run2, reg2.exit_guard);
        while ev_rx.try_recv().is_ok() {}

        let eng_wait = Arc::clone(&eng);
        let did2_task = did2.clone();
        let task2 = tokio::spawn(async move {
            let mut tried: HashSet<String> = ["direct".to_string()].into_iter().collect();
            let ok = eng_wait
                .trigger_worker_reconnect(
                    &did2_task,
                    run2,
                    &settings2,
                    "rapidgator",
                    "https://rapidgator.net/file/reconn_wait.bin",
                    false,
                    false,
                    &mut tried,
                    &pause2,
                    &cancel2,
                    &pause_n2,
                    &cancel_n2,
                )
                .await;
            (ok, tried)
        });

        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while !eng.reconnect.is_pending() && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            eng.reconnect.is_pending(),
            "trigger_worker_reconnect must enter try_reconnect active-transfer wait"
        );

        let pause_t0 = Instant::now();
        reg2.pause_token.store(true, Ordering::Release);
        let (ok2, tried2) = tokio::time::timeout(Duration::from_secs(2), task2)
            .await
            .expect("pause_token during try_reconnect wait must abort promptly")
            .unwrap();
        assert!(!ok2, "paused trigger_worker_reconnect must return false");
        assert!(
            pause_t0.elapsed() < Duration::from_secs(2),
            "abort should complete promptly after pause_token flips"
        );
        assert!(!eng.reconnect.is_pending());
        assert!(!marker2.exists());
        assert!(tried2.contains("direct"));
        {
            let map = eng.downloads.read();
            let it = map.get(&did2).unwrap();
            assert_eq!(
                it.resolved_url,
                "https://cdn.rapidgator.net/direct/reconn_wait.bin"
            );
            assert_eq!(it.downloaded_bytes, 2048);
        }
        while let Ok(ev) = ev_rx.try_recv() {
            assert!(
                !matches!(ev, EngineEvent::Toast { .. }),
                "aborted reconnect must not emit IP Reconnected toast: {ev:?}"
            );
        }
        drop(guard2);
        drop(guard_blk);
        eng.shutdown().await;

        // 3. End-to-end `run_download_worker` (`QuotaCooldown` -> `trigger_worker_reconnect` wait):
        //    pausing via `pause_download` aborts reconnect and MUST NOT fall through to
        //    `pause_item_on_quota` (item stays `Paused` with empty `error` and `quota_reset_at == 0`).
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = proxy_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let resp = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 180\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let eng_e2e = AetherEngine::open(&dir.path().join("reconn_e2e.db")).unwrap();
        let marker3 = dir.path().join("reconnect_ran_3.txt");
        eng_e2e
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.proxy_mode = "auto_rotate".into();
                s.reconnect_enabled = true;
                s.reconnect_wait_for_active = true;
                s.reconnect_command = format!("echo ran > \"{}\"", marker3.display());
                s.chunks_per_download = 1;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let added = eng_e2e
            .proxies
            .add_proxies_from_text(&format!("http://127.0.0.1:{proxy_port}"))
            .unwrap();
        assert_eq!(added.len(), 1);
        for direct_id in DUAL_STACK_DIRECT_IDS {
            eng_e2e
                .quotas
                .set_cooldown("example", 180.0, "direct cooled", true, direct_id);
        }

        let mut blk_e2e = DownloadItem::new(
            "https://example.com/e2e_blocker.bin".into(),
            "e2e_blocker.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        blk_e2e.engine = "http".into();
        blk_e2e.status = DownloadStatus::Downloading;
        blk_e2e.supports_range = false;
        let blk_e2e_id = blk_e2e.id.clone();
        eng_e2e.db.upsert_download(&blk_e2e, true).unwrap();
        eng_e2e
            .downloads
            .write()
            .insert(blk_e2e_id.clone(), blk_e2e);
        let reg_blk_e2e = eng_e2e.register_worker_task(&blk_e2e_id);
        let guard_blk_e2e = ActiveTaskGuard::worker(
            Arc::clone(&eng_e2e),
            blk_e2e_id.clone(),
            reg_blk_e2e.run_id,
            reg_blk_e2e.exit_guard,
        );

        let mut item_e2e = DownloadItem::new(
            "http://example.invalid/quota_pause.bin".into(),
            "quota_pause.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item_e2e.engine = "http".into();
        item_e2e.host_key = "example".into();
        item_e2e.status = DownloadStatus::Downloading;
        let did_e2e = item_e2e.id.clone();
        eng_e2e.db.upsert_download(&item_e2e, true).unwrap();
        eng_e2e
            .downloads
            .write()
            .insert(did_e2e.clone(), item_e2e);

        let reg_e2e = eng_e2e.register_worker_task(&did_e2e);
        let eng_w = Arc::clone(&eng_e2e);
        let did_w = did_e2e.clone();
        let worker_e2e = tokio::spawn(async move {
            eng_w.run_download_worker(did_w, reg_e2e).await;
        });

        let pending_deadline = Instant::now() + Duration::from_secs(5);
        while !eng_e2e.reconnect.is_pending() && Instant::now() < pending_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            eng_e2e.reconnect.is_pending(),
            "worker hitting QuotaCooldown must enter trigger_worker_reconnect"
        );

        assert!(eng_e2e.pause_download(&did_e2e));
        tokio::time::timeout(Duration::from_secs(3), worker_e2e)
            .await
            .expect("worker paused during reconnect must exit promptly")
            .unwrap();
        proxy_server.abort();

        assert!(!marker3.exists());
        {
            let map = eng_e2e.downloads.read();
            let it = map.get(&did_e2e).unwrap();
            assert_eq!(it.status, DownloadStatus::Paused);
            assert_eq!(
                it.quota_reset_at, 0.0,
                "user pause during reconnect must not fall through to pause_item_on_quota"
            );
            assert!(
                it.error.is_empty(),
                "user pause during reconnect must not write quota error: {:?}",
                it.error
            );
        }
        let db_e2e = eng_e2e
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == did_e2e)
            .unwrap();
        assert_eq!(db_e2e.status, DownloadStatus::Paused);
        assert_eq!(db_e2e.quota_reset_at, 0.0);
        assert!(db_e2e.error.is_empty());

        drop(guard_blk_e2e);
        eng_e2e.shutdown().await;
    }

    #[test]
    fn merge_and_format_cookie_header_reuses_capture_cookies_with_strict_rfc6265_scoping() {
        use aether_capture::cookies::StoredCookie;

        let capture_cks = vec![
            StoredCookie {
                domain: ".host.example".into(),
                include_subdomains: true,
                path: "/".into(),
                secure: true,
                http_only: true,
                expires: 0,
                name: "cf_clearance".into(),
                value: "fresh_capture_token".into(),
                same_site: None,
            },
            StoredCookie {
                domain: "dl.host.example".into(),
                include_subdomains: false,
                path: "/files".into(),
                secure: false,
                http_only: false,
                expires: 0,
                name: "dl_slot".into(),
                value: "slot_abc".into(),
                same_site: None,
            },
        ];
        let browser_cks = vec![
            StoredCookie {
                domain: ".host.example".into(),
                include_subdomains: true,
                path: "/".into(),
                secure: true,
                http_only: true,
                expires: 0,
                name: "cf_clearance".into(),
                value: "stale_browser_token".into(),
                same_site: None,
            },
            StoredCookie {
                domain: ".host.example".into(),
                include_subdomains: true,
                path: "/".into(),
                secure: false,
                http_only: false,
                expires: 0,
                name: "account_session".into(),
                value: "logged_in_user".into(),
                same_site: None,
            },
        ];

        // HTTPS matching host & path: capture `cf_clearance` takes precedence + merged with browser session
        let https_hdr = merge_and_format_cookie_header(
            capture_cks.clone(),
            browser_cks.clone(),
            "https://dl.host.example/files/pack.zip",
        )
        .expect("matching HTTPS URL must receive merged cookies");
        assert!(https_hdr.contains("cf_clearance=fresh_capture_token"));
        assert!(!https_hdr.contains("stale_browser_token"));
        assert!(https_hdr.contains("account_session=logged_in_user"));
        assert!(https_hdr.contains("dl_slot=slot_abc"));

        // Plain HTTP: `Secure` cookie (`cf_clearance`) MUST be excluded!
        let http_hdr = merge_and_format_cookie_header(
            capture_cks.clone(),
            browser_cks.clone(),
            "http://dl.host.example/files/pack.zip",
        )
        .expect("non-secure cookies still match HTTP");
        assert!(!http_hdr.contains("cf_clearance"));
        assert!(http_hdr.contains("account_session=logged_in_user"));
        assert!(http_hdr.contains("dl_slot=slot_abc"));

        // Unrelated domain: zero cookie leakage!
        let other_hdr = merge_and_format_cookie_header(
            capture_cks,
            browser_cks,
            "https://unrelated.example/files/pack.zip",
        );
        assert!(other_hdr.is_none());
    }

    #[tokio::test]
    async fn torrent_require_encryption_fails_closed_on_native_without_retries() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.torrent_engine = "native".into();
                s.torrent_require_encryption = true;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        let mut item = DownloadItem::new(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=test".into(),
            "test".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.engine = "torrent".into();
        item.status = DownloadStatus::Downloading;
        let dl_id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(dl_id.clone(), item);

        let reg = engine.register_worker_task(&dl_id);
        let started = Instant::now();
        Arc::clone(&engine).run_download_worker(dl_id.clone(), reg).await;

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "fail-closed torrent encryption check must fail immediately without retries"
        );
        let failed = engine.downloads.read().get(&dl_id).unwrap().clone();
        assert_eq!(failed.status, DownloadStatus::Failed);
        assert!(
            failed.error.to_ascii_lowercase().contains("encryption"),
            "expected actionable encryption error on DownloadItem, got: {}",
            failed.error
        );
        assert!(failed.torrent_gid.is_empty());

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn resolve_file_host_does_not_leak_hoster_or_secure_cookies_cross_site() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let cookies_file = dir.path().join("cookies.txt");
        // Write Netscape cookies:
        // - `catbox_sess` (non-secure) & `catbox_sec` (Secure) for `.catbox.moe`
        // - `cdn_tok` for `thirdparty-cdn.example`
        // - `rg_sec` (Secure) & `rg_pref` (non-secure) for `.rapidgator.net`
        fs::write(
            &cookies_file,
            concat!(
                "# Netscape HTTP Cookie File\n",
                ".catbox.moe\tTRUE\t/\tFALSE\t0\tcatbox_sess\tHOSTER_SECRET_COOKIE\n",
                ".catbox.moe\tTRUE\t/\tTRUE\t0\tcatbox_sec\tHOSTER_SECURE_ONLY\n",
                "thirdparty-cdn.example\tFALSE\t/\tFALSE\t0\tcdn_tok\tCDN_SCOPED_OK\n",
                ".rapidgator.net\tTRUE\t/\tTRUE\t0\trg_sec\tRG_SECURE_SECRET\n",
                ".rapidgator.net\tTRUE\t/\tFALSE\t0\trg_pref\tRG_PLAIN_PREF\n",
            ),
        )
        .unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.cookies_browser = "file".into();
                s.cookies_file = cookies_file.to_string_lossy().into_owned();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let settings = engine.get_settings();

        // 1. Direct unit check of `attach_post_resolution_cookie`:
        //    - Same URL keeps initial cookies
        let initial_rg = engine
            .load_cookie_header_for_url("https://rapidgator.net/file/123", false, &settings)
            .await;
        assert!(
            initial_rg
                .as_deref()
                .is_some_and(|c| c.contains("RG_SECURE_SECRET") && c.contains("RG_PLAIN_PREF"))
        );
        let mut same_hdrs = HashMap::new();
        engine
            .attach_post_resolution_cookie(
                &mut same_hdrs,
                "https://rapidgator.net/file/123",
                "https://rapidgator.net/file/123",
                initial_rg.clone(),
                false,
                &settings,
            )
            .await;
        assert!(same_hdrs
            .get("Cookie")
            .is_some_and(|c| c.contains("RG_SECURE_SECRET")));

        //    - Cross-site Debrid CDN URL MUST discard filehoster cookies (zero leak!)
        let mut debrid_hdrs = HashMap::new();
        engine
            .attach_post_resolution_cookie(
                &mut debrid_hdrs,
                "https://rapidgator.net/file/123",
                "https://dl.real-debrid.com/d/TOKEN/file.bin",
                initial_rg.clone(),
                false,
                &settings,
            )
            .await;
        assert!(
            !debrid_hdrs.contains_key("Cookie"),
            "filehoster cookies MUST NEVER leak cross-site to Debrid CDN: {debrid_hdrs:?}"
        );

        //    - Same-host HTTPS -> HTTP downgrade MUST strip `Secure` cookie!
        let mut downgrade_hdrs = HashMap::new();
        engine
            .attach_post_resolution_cookie(
                &mut downgrade_hdrs,
                "https://rapidgator.net/file/123",
                "http://rapidgator.net/dl/123",
                initial_rg,
                false,
                &settings,
            )
            .await;
        let down_ck = downgrade_hdrs.get("Cookie").cloned().unwrap_or_default();
        assert!(
            !down_ck.contains("RG_SECURE_SECRET"),
            "Secure cookie must NOT leak after HTTPS->HTTP downgrade: {down_ck}"
        );
        assert!(
            down_ck.contains("RG_PLAIN_PREF"),
            "non-Secure cookie on same host remains valid: {down_ck}"
        );

        // 2. End-to-end `execute_http_download` + `resolve_file_host()` via local HTTP proxy:
        //    `http://files.catbox.moe/abc.bin` redirects 302 -> `http://thirdparty-cdn.example/payload.bin`
        let payload = b"resolved-cross-site-payload-bytes".to_vec();
        let catbox_cookies = Arc::new(Mutex::new(Vec::<String>::new()));
        let cdn_cookies = Arc::new(Mutex::new(Vec::<String>::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let srv_payload = payload.clone();
        let srv_catbox = Arc::clone(&catbox_cookies);
        let srv_cdn = Arc::clone(&cdn_cookies);
        let proxy_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let data = srv_payload.clone();
                let cb_log = Arc::clone(&srv_catbox);
                let cdn_log = Arc::clone(&srv_cdn);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut lines = req.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let target = parts.next().unwrap_or("/");
                    let mut cookie_val = String::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("cookie")
                        {
                            cookie_val = v.trim().to_string();
                        }
                    }
                    if target.contains("files.catbox.moe") {
                        cb_log.lock().push(cookie_val);
                        let resp = "HTTP/1.1 302 Found\r\nLocation: http://thirdparty-cdn.example/payload.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if target.contains("thirdparty-cdn.example") {
                        cdn_log.lock().push(cookie_val);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        if !method.eq_ignore_ascii_case("HEAD") {
                            let _ = sock.write_all(&data).await;
                        }
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let mut item = DownloadItem::new(
            "http://files.catbox.moe/abc.bin".into(),
            "abc.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Downloading;
        let dl_id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(dl_id.clone(), item.clone());

        let mut route = RouteSpec::direct();
        route.route_id = "test_proxy".into();
        route.is_direct = false;
        route.proxy_url = Some(format!("http://127.0.0.1:{proxy_port}"));

        let reg = engine.register_worker_task(&dl_id);
        let final_path = engine
            .execute_http_hop(
                &dl_id,
                reg.run_id,
                &item,
                &settings,
                &route,
                "catbox.moe",
                false,
                false,
                &reg.pause_token,
                &reg.cancel_token,
                &reg.pause_notify,
                &reg.cancel_notify,
            )
            .await
            .expect("proxied resolved download must succeed");

        assert_eq!(fs::read(&final_path).unwrap(), payload);
        let cb_seen = catbox_cookies.lock().clone();
        let cdn_seen = cdn_cookies.lock().clone();
        assert!(
            cb_seen.iter().any(|c| c.contains("HOSTER_SECRET_COOKIE")),
            "filehoster resolver request should receive hoster cookie; saw {cb_seen:?}"
        );
        assert!(
            !cdn_seen.is_empty(),
            "resolved cross-site CDN must have been contacted"
        );
        for c in &cdn_seen {
            assert!(
                !c.contains("HOSTER_SECRET_COOKIE") && !c.contains("HOSTER_SECURE_ONLY"),
                "filehoster cookies MUST NEVER leak to resolved cross-site host: {cdn_seen:?}"
            );
        }
        assert!(
            cdn_seen.iter().any(|c| c.contains("CDN_SCOPED_OK")),
            "resolved host should receive its own RFC 6265-scoped cookies; saw {cdn_seen:?}"
        );

        proxy_srv.abort();
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn mega_quota_exceeded_cools_rotating_base_proxy_when_cannot_hop() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("h2_mega_rot.db")).unwrap();

        // Configure a single rotating proxy under `always_proxy` so direct fallback is disabled.
        let added = engine
            .add_proxies_from_text("http://user-session-{session}:pass@127.0.0.1:18080")
            .unwrap();
        assert_eq!(added.len(), 1);
        let base_pid = added[0].id.clone();

        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.proxy_mode = "always_proxy".into();
                s.quota_auto_resume = true;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let settings = engine.get_settings();

        let mut mega_item = DownloadItem::new(
            "https://mega.nz/file/AbCdEfGh#key123".into(),
            "mega_rot.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        mega_item.engine = "mega".into();
        mega_item.host_key = "mega".into();
        mega_item.status = DownloadStatus::Downloading;
        let dl_id = mega_item.id.clone();
        engine.db.upsert_download(&mega_item, true).unwrap();
        engine.downloads.write().insert(dl_id.clone(), mega_item.clone());
        let reg = engine.register_worker_task(&dl_id);
        let mut guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dl_id.clone(),
            reg.run_id,
            reg.exit_guard,
        );

        // Simulate `route_hops` already at `MAX_ROUTE_FAILOVER_HOPS - 1` (e.g., after earlier
        // hops on other routes) so ONE rotating circuit hit makes `route_hops == MAX_ROUTE_FAILOVER_HOPS`
        // while `rot_attempts == 1 < MAX_ROTATING_PROXY_CIRCUITS`, and suppose `!can_hop` because
        // `route_hops` hits the cap or no alternate route exists:
        let circuit_route = RouteSpec {
            route_id: format!("{base_pid}#circ01"),
            label: "Rotating Proxy".into(),
            proxy_url: Some("http://user-session-circ01:pass@127.0.0.1:18080".into()),
            local_address: None,
            is_direct: false,
            password: "pass".into(),
            ..RouteSpec::direct()
        };
        let mut tried_routes = HashSet::new();
        let mut route_hops = 1usize;
        let mut rotating_earliest: RotatingEarliestMap = HashMap::new();
        let mut last_quota_state: Option<LastQuotaState> = None;

        // Exercise the `!can_hop` fallback path while `rot_attempts < MAX_ROTATING_PROXY_CIRCUITS`
        // and `route_hops <= MAX_ROUTE_FAILOVER_HOPS`!
        let reason = "MEGA bandwidth quota exceeded (resets in 600s)";
        let (mut reset_ts, resolved_base, is_rot) = engine.record_quota_cooldown_for_route(
            "mega",
            600.0,
            true,
            reason,
            &circuit_route,
            &mut tried_routes,
            &mut route_hops,
            &mut rotating_earliest,
            &mut last_quota_state,
        );
        assert!(is_rot);
        assert_eq!(resolved_base, base_pid);
        assert!(
            engine.quotas.is_route_cooling("mega", &base_pid).is_none(),
            "base_pid should not be cooled yet after a single circuit attempt while hops remain"
        );

        // Simulate `!can_hop` (e.g. proxy becomes unavailable for further hopping via host filter)
        let mut blocked_settings = settings.clone();
        blocked_settings.proxy_mode = "off".into();
        // Cool direct so `has_alternate_route` returns false, forcing the `!can_hop` fallback path
        engine
            .quotas
            .set_cooldown("mega", 600.0, reason, true, "direct");
        let can_hop = engine.finalize_quota_route_hop(
            &blocked_settings,
            "mega",
            &mega_item.url,
            &mega_item.quality_label,
            &resolved_base,
            is_rot,
            route_hops,
            &mut tried_routes,
            &rotating_earliest,
            &mut reset_ts,
            &mut last_quota_state,
        );
        assert!(!can_hop, "no alternate route should remain");
        assert!(
            engine.quotas.is_route_cooling("mega", &base_pid).is_some(),
            "H2: MegaQuotaExceeded !can_hop fallback MUST cool base_pid so scheduler cannot loop"
        );
        let lq = last_quota_state
            .as_ref()
            .expect("last_quota_state must be updated consistently");
        assert_eq!(lq.host_key, "mega");
        assert!(
            (lq.reset_ts - reset_ts).abs() < 1.0,
            "last_quota_state.reset_ts must match cooled base_pid reset_ts"
        );

        // Pause item on quota and verify `reconcile_quota_auto_resume` keeps it paused (no 500ms spin!)
        engine.pause_item_on_quota(&dl_id, reg.run_id, "mega", reset_ts, reason);
        guard.mark_finished();
        drop(guard);

        assert!(
            !engine.reconcile_quota_auto_resume(),
            "reconcile_quota_auto_resume must NOT immediately wake MEGA item when base_pid is cooled"
        );
        assert_eq!(
            engine.downloads.read().get(&dl_id).unwrap().status,
            DownloadStatus::Paused
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn mark_item_failed_if_current_emits_notification_and_quota_batcher_fetch_max_avoids_double_count() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("m11_l8.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        // 1. M11: mark_item_failed_if_current emits Notification("Download Failed", ...)
        let mut item = DownloadItem::new(
            "https://example.com/fail_me.bin".into(),
            "fail_me.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Downloading;
        let dl_id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(dl_id.clone(), item);
        let reg = engine.register_worker_task(&dl_id);
        let mut guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dl_id.clone(),
            reg.run_id,
            reg.exit_guard,
        );
        let mut imp_rx = engine.subscribe_imperative();

        engine.mark_item_failed_if_current(&dl_id, reg.run_id, "HTTP 500 Server Error");
        guard.mark_finished();
        drop(guard);

        let mut saw_notif = false;
        while let Ok(ev) = imp_rx.try_recv() {
            if let EngineEvent::Notification { title, body } = ev
                && title == "Download Failed"
                && body.contains("fail_me.bin")
                && body.contains("HTTP 500 Server Error")
            {
                saw_notif = true;
            }
        }
        assert!(
            saw_notif,
            "mark_item_failed_if_current must emit a Download Failed notification when not shutting down"
        );

        // 2. L8: fetch_max prevents out-of-order progress updates from double-counting bytes
        let qb = QuotaBatcher::new("mega".into(), Arc::clone(&engine.quotas));
        let prev = AtomicU64::new(0);
        for &reported in &[1000u64, 800, 1200, 1100, 1500] {
            if reported == 0 {
                prev.store(0, Ordering::Relaxed);
            } else {
                let old = prev.fetch_max(reported, Ordering::Relaxed);
                if reported > old {
                    qb.record(reported - old);
                }
            }
        }
        qb.flush();
        let snap = engine.quotas.get_snapshot();
        let mega_used = snap
            .hosts
            .iter()
            .find(|h| h.host == "mega")
            .map(|h| h.used_bytes)
            .unwrap_or(0);
        assert_eq!(
            mega_used, 1500,
            "out-of-order progress callbacks must never double-count quota bytes"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn post_promotion_non_cancelled_supersession_completes_cleanly_and_successor_exits_noop() {
        use std::io::{Cursor, Write as _};
        use zip::write::SimpleFileOptions;
        use zip::{AesMode, CompressionMethod, ZipWriter};

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("p3_e1_worker.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = false;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        let sensitive_headers = || {
            let mut h = HashMap::new();
            h.insert("Cookie".into(), "session=top-secret".into());
            h.insert("Authorization".into(), "Bearer secret-jwt".into());
            h.insert("Referer".into(), "https://example.com/files".into());
            h
        };

        // 1. Standard worker promoted `.aetherpart -> final_path`, then Pause -> Resume bumped
        //    `worker_run_ids` to `R2` and spawned `R2` waiting on `R1`'s exit barrier while
        //    `R1.cancel_token` stayed false. `R1` MUST commit `Completed` cleanly and `R2` MUST
        //    exit as a no-op without failing or overwriting `final_path`!
        let payload = b"promoted-regular-download-payload";
        let final_bin = dl_dir.join("promoted.bin");
        fs::write(&final_bin, payload).unwrap();

        let mut item = DownloadItem::new(
            "http://127.0.0.1:1/unreachable-if-r2-runs.bin".into(),
            "promoted.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Downloading;
        item.total_bytes = payload.len() as u64;
        item.downloaded_bytes = payload.len() as u64;
        item.extra_headers = sensitive_headers();
        let dl_id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(dl_id.clone(), item);

        let reg1 = engine.register_worker_task(&dl_id);
        engine.claim_io_owner(&dl_id, reg1.run_id);
        let mut guard1 = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dl_id.clone(),
            reg1.run_id,
            reg1.exit_guard,
        );

        // Concurrent Pause -> Force Start bumps `worker_run_ids` to `R2` and spawns `R2` behind `R1`.
        assert!(engine.pause_download(&dl_id));
        assert!(engine.force_start_download(&dl_id));
        assert!(!engine.is_current_worker(&dl_id, reg1.run_id));
        assert!(!reg1.cancel_token.load(Ordering::Acquire));

        let action = engine.commit_promoted_download_transition(
            &dl_id,
            reg1.run_id,
            &reg1.cancel_token,
            &reg1.cancel_notify,
            Some(&final_bin),
        );
        assert_eq!(
            action,
            PostTransferAction::AlreadyCompleted {
                probe_encryption: false
            }
        );

        guard1.mark_finished();
        drop(guard1);

        // Wait for successor `R2` to unblock and exit cleanly as a no-op.
        let deadline = Instant::now() + Duration::from_secs(3);
        while !engine.active_tasks.lock().is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            engine.active_tasks.lock().is_empty(),
            "successor worker R2 must exit cleanly as a no-op"
        );
        assert!(!engine.worker_run_ids.lock().contains_key(&dl_id));
        assert_eq!(fs::read(&final_bin).unwrap(), payload);

        let mem_bin = engine.downloads.read().get(&dl_id).unwrap().clone();
        assert_eq!(mem_bin.status, DownloadStatus::Completed);
        assert!(mem_bin.completed_at.is_some());
        assert!(mem_bin.error.is_empty());
        assert!(!mem_bin.extra_headers.contains_key("Cookie"));
        assert!(!mem_bin.extra_headers.contains_key("Authorization"));
        assert_eq!(
            mem_bin.extra_headers.get("Referer").map(String::as_str),
            Some("https://example.com/files")
        );
        let db_bin = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_id)
            .unwrap();
        assert_eq!(db_bin.status, DownloadStatus::Completed);
        assert!(db_bin.completed_at.is_some());

        // 2. Auto-extract ZIP: Pause -> Resume supersedes `worker_run_ids` after promotion; `R1`
        //    transitions atomically to `Extracting`, reclaims `worker_run_ids`, and any successor
        //    hitting the `Extracting` early-exit guard MUST NOT clear `R1`'s `worker_run_ids`!
        engine
            .update_settings(|s| {
                s.auto_extract = true;
            })
            .unwrap();
        let mut zip_cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut zip_cur);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("worker_extracted.txt", opts).unwrap();
            zw.write_all(b"worker-post-promotion-extract-ok").unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = zip_cur.into_inner();
        let final_zip = dl_dir.join("promoted_pack.zip");
        fs::write(&final_zip, &zip_bytes).unwrap();

        let mut zitem = DownloadItem::new(
            "http://127.0.0.1:1/unreachable-zip.zip".into(),
            "promoted_pack.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        zitem.status = DownloadStatus::Downloading;
        zitem.auto_extract = true;
        zitem.total_bytes = zip_bytes.len() as u64;
        zitem.downloaded_bytes = zip_bytes.len() as u64;
        zitem.extra_headers = sensitive_headers();
        let zip_id = zitem.id.clone();
        engine.db.upsert_download(&zitem, true).unwrap();
        engine.downloads.write().insert(zip_id.clone(), zitem);

        let zreg1 = engine.register_worker_task(&zip_id);
        engine.claim_io_owner(&zip_id, zreg1.run_id);
        let mut zguard1 = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            zip_id.clone(),
            zreg1.run_id,
            zreg1.exit_guard,
        );

        assert!(engine.pause_download(&zip_id));
        assert!(engine.force_start_download(&zip_id));
        assert!(!engine.is_current_worker(&zip_id, zreg1.run_id));

        let zaction = engine.commit_promoted_download_transition(
            &zip_id,
            zreg1.run_id,
            &zreg1.cancel_token,
            &zreg1.cancel_notify,
            Some(&final_zip),
        );
        assert_eq!(zaction, PostTransferAction::ProceedExtract);
        assert_eq!(
            engine.downloads.read().get(&zip_id).unwrap().status,
            DownloadStatus::Extracting
        );
        assert!(
            engine.is_current_worker(&zip_id, zreg1.run_id),
            "R1 must reclaim worker_run_ids for post-promotion extraction"
        );

        // Verify an independent late worker entering `run_download_worker_inner` while `R1` owns
        // `Extracting` exits cleanly as a no-op and preserves `R1` in `worker_run_ids`!
        let stray_pause = Arc::new(AtomicBool::new(false));
        let stray_cancel = Arc::new(AtomicBool::new(false));
        let stray_pnotify = Arc::new(Notify::new());
        let stray_cnotify = Arc::new(Notify::new());
        let stray_res = engine
            .run_download_worker_inner(
                &zip_id,
                zreg1.run_id + 999,
                &stray_pause,
                &stray_cancel,
                &stray_pnotify,
                &stray_cnotify,
            )
            .await;
        assert!(stray_res.is_ok());
        assert!(
            engine.is_current_worker(&zip_id, zreg1.run_id),
            "stray successor hitting Extracting guard must not clear R1's worker_run_ids"
        );

        let mut extract_outcome = engine
            .maybe_extract_completed(&zip_id, zreg1.run_id, &final_zip, &zreg1.cancel_token)
            .await
            .expect("R1 extraction must succeed");
        let dec = engine.finalize_post_extract_step(
            &zip_id,
            zreg1.run_id,
            &zreg1.cancel_token,
            &mut extract_outcome,
        );
        assert!(matches!(dec, PostExtractDecision::Completed(_)));

        zguard1.mark_finished();
        drop(zguard1);

        let deadline2 = Instant::now() + Duration::from_secs(3);
        while !engine.active_tasks.lock().is_empty() && Instant::now() < deadline2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(engine.active_tasks.lock().is_empty());
        assert!(!engine.worker_run_ids.lock().contains_key(&zip_id));

        let mem_zip = engine.downloads.read().get(&zip_id).unwrap().clone();
        assert_eq!(mem_zip.status, DownloadStatus::Completed);
        assert!(mem_zip.completed_at.is_some());
        assert!(mem_zip.error.is_empty());
        assert!(!mem_zip.extracted_dir.is_empty());
        assert_eq!(
            fs::read(Path::new(&mem_zip.extracted_dir).join("worker_extracted.txt")).unwrap(),
            b"worker-post-promotion-extract-ok"
        );

        // 3. Non-auto-extract encrypted ZIP: commits `Completed` atomically and read-only
        //    `probe_completed_archive_encryption` updates `password_protected` without touching status.
        engine
            .update_settings(|s| {
                s.auto_extract = false;
            })
            .unwrap();
        let mut enc_cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut enc_cur);
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .with_aes_encryption(AesMode::Aes256, "hunter2");
            zw.start_file("pw.txt", opts).unwrap();
            zw.write_all(b"classified").unwrap();
            zw.finish().unwrap();
        }
        let enc_bytes = enc_cur.into_inner();
        let final_enc = dl_dir.join("worker_locked.zip");
        fs::write(&final_enc, &enc_bytes).unwrap();

        let mut eitem = DownloadItem::new(
            "http://127.0.0.1:1/worker_locked.zip".into(),
            "worker_locked.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        eitem.status = DownloadStatus::Downloading;
        eitem.auto_extract = false;
        eitem.total_bytes = enc_bytes.len() as u64;
        eitem.downloaded_bytes = enc_bytes.len() as u64;
        let enc_id = eitem.id.clone();
        engine.db.upsert_download(&eitem, true).unwrap();
        engine.downloads.write().insert(enc_id.clone(), eitem);

        let ereg = engine.register_worker_task(&enc_id);
        let mut eguard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            enc_id.clone(),
            ereg.run_id,
            ereg.exit_guard,
        );
        let mut imp_rx = engine.subscribe_imperative();

        let eaction = engine.commit_promoted_download_transition(
            &enc_id,
            ereg.run_id,
            &ereg.cancel_token,
            &ereg.cancel_notify,
            Some(&final_enc),
        );
        assert_eq!(
            eaction,
            PostTransferAction::AlreadyCompleted {
                probe_encryption: true
            }
        );
        assert!(!engine.pause_download(&enc_id));
        assert!(!engine.force_start_download(&enc_id));
        engine
            .probe_completed_archive_encryption(&enc_id, &final_enc, &ereg.cancel_token)
            .await;
        eguard.mark_finished();
        drop(eguard);

        let mem_enc = engine.downloads.read().get(&enc_id).unwrap().clone();
        assert_eq!(mem_enc.status, DownloadStatus::Completed);
        assert!(mem_enc.password_protected);
        let mut saw_pw = false;
        while let Ok(ev) = imp_rx.try_recv() {
            if let EngineEvent::ArchivePasswordDetected {
                download_id,
                is_completed,
                ..
            } = ev
                && download_id == enc_id
                && is_completed
            {
                saw_pw = true;
            }
        }
        assert!(saw_pw);

        // 4. Concurrent removal before `commit_promoted_download_transition`: returns DoneSilent
        //    and never resurrects the deleted item.
        let mut ditem = DownloadItem::new(
            "http://127.0.0.1:1/deleted.bin".into(),
            "deleted.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        ditem.status = DownloadStatus::Downloading;
        let del_id = ditem.id.clone();
        engine.db.upsert_download(&ditem, true).unwrap();
        engine.downloads.write().insert(del_id.clone(), ditem);
        let dreg = engine.register_worker_task(&del_id);
        let mut dguard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            del_id.clone(),
            dreg.run_id,
            dreg.exit_guard,
        );
        engine.downloads.write().remove(&del_id);
        assert_eq!(
            engine.commit_promoted_download_transition(
                &del_id,
                dreg.run_id,
                &dreg.cancel_token,
                &dreg.cancel_notify,
                None,
            ),
            PostTransferAction::DoneSilent
        );
        assert!(!engine.downloads.read().contains_key(&del_id));
        dguard.mark_finished();
        drop(dguard);

        engine.shutdown().await;
    }
}
