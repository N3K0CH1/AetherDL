// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

//! Mode A: Parallel multi-chunk HTTP downloader with independent per-worker HTTP/1.1 TCP sockets,
//! concurrency step-down (`N -> N/2 -> 1`), `If-Range` / HTTP 416 clean restart, dynamic 10s
//! straggler stall failover, async offloaded disk writes, and prompt bisection snapshot persistence.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aether_core::fs_io::{
    ensure_disk_space, fast_preallocate_async, is_enospc, safe_unlink_async, win_long_fs_path,
};
use aether_core::models::ChunkState;
use aether_core::quotas::parse_retry_after_header;
use aether_core::security::is_loopback_url;
use futures::StreamExt;
use http::Method;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::chunk_pool::{ChunkPoolCoordinator, ChunkWritePipeline};
use crate::client::{
    is_chrome_tls_host, map_wreq_error, mark_chrome_tls_host, parse_content_encoding_chain,
    parse_content_range, parse_content_range_total, parse_strong_etag, send_with_redirects_guarded,
};
use crate::limiter::SpeedMeter;
use crate::{
    CHUNK_THRESHOLD_BYTES, HOST_CAP_TTL_SECONDS, HTTP_SLICE_MAX, MAX_CHUNK_RETRIES, MAX_CHUNKS,
    NetError, NetResult,
};

use super::single_stream::run_single_stream_http;
use super::{
    HttpDownloadOptions, ProgressUpdate, RuntimeHostCapTable, SharedTransferState, StopOrTimeout,
    build_request_headers, check_archive_encryption_and_notify, check_file_tail_encryption_async,
    chunks_valid_for_file, contiguous_prefix_len, dynamic_stall_timeout, extract_user_agent,
    fire_verdict, http_last_modified_mismatch, make_worker_http1_client, merge_stream_flush_error,
    read_html_snippet, sleep_interruptible_notify, take_highest_priority_http_error, url_host,
    validate_refreshed_http_url, wait_for_stop_signal, wait_or_cancel,
};

#[derive(Debug, Clone)]
pub(super) struct DownshiftSignal {
    pub(super) status_code: u16,
    pub(super) preserve_range: bool,
    pub(super) if_range_mismatch: bool,
    pub(super) all_workers_failed_403: bool,
    pub(super) new_total_bytes: u64,
    pub(super) new_etag: String,
    pub(super) new_last_modified: String,
}

pub(super) enum MultiChunkErr {
    Net(NetError),
    Downshift(DownshiftSignal),
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_multi_chunk_with_stepdown(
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
                    safe_unlink_async(&mc_part).await.map_err(|e| {
                        NetError::Other(format!(
                            "Failed to unlink stale part on If-Range mismatch: {e}"
                        ))
                    })?;
                    let part_removed = !win_long_fs_path(&mc_part).exists();
                    if_range_restarts += 1;
                    let exhausted = same_total_if_range_count >= 2 || if_range_restarts >= 2;
                    let reset_total = {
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
                        super::emit_http_metadata(opts, &st);
                        st.total_bytes
                    };
                    if let Some(ref cb) = opts.on_progress {
                        cb(ProgressUpdate {
                            downloaded_bytes: 0,
                            total_bytes: reset_total,
                            speed_bps: 0.0,
                            eta_seconds: 0,
                            chunks: Vec::new(),
                        });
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
                if matches!(ds.status_code, 403 | 410)
                    && !url_refreshed
                    && let Some(ref refresh_cb) = opts.on_refresh_url
                {
                    let refreshed = match wait_or_cancel(
                        refresh_cb(),
                        Some(Duration::from_secs(30)),
                        &opts.pause_token,
                        &opts.cancel_token,
                        opts.pause_notify.as_ref(),
                        opts.cancel_notify.as_ref(),
                        None,
                    )
                    .await
                    {
                        StopOrTimeout::Ready(val) => val,
                        StopOrTimeout::Stopped => {
                            return Err(if opts.cancel_token.load(Ordering::Relaxed) {
                                NetError::Cancelled
                            } else {
                                NetError::Paused
                            });
                        }
                        StopOrTimeout::TimedOut => None,
                    };
                    if let Some((new_u, new_h)) = refreshed {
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
                            super::emit_http_metadata(opts, &st);
                        }
                        mc_url = new_u;
                        mc_headers = new_h;
                        continue;
                    }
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
                // Mid-download 403/401 when prior progress proves the link worked and then
                // expired (URL refresh absent or failed) — fail fast without poisoning host_caps
                // or wasting step-down retries. At byte 0, allow single-stream fallback so strict
                // 1-connection WAF/anti-leech servers that 403 parallel bursts still succeed.
                if matches!(ds.status_code, 401 | 403) && (keep_prefix > 0 || has_non_prefix) {
                    return Err(NetError::permanent_http(
                        ds.status_code,
                        format!(
                            "HTTP {} while downloading (link/session expired)",
                            ds.status_code
                        ),
                    ));
                }
                let is_server_cap_signal = matches!(ds.status_code, 429 | 503 | 502 | 200);
                let next_chunks = {
                    let next = if matches!(ds.status_code, 401 | 403) {
                        1
                    } else if ds.preserve_range {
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
                    sleep_interruptible_notify(
                        Duration::from_millis(350),
                        &opts.pause_token,
                        &opts.cancel_token,
                        opts.pause_notify.as_ref(),
                        opts.cancel_notify.as_ref(),
                        None,
                    )
                    .await;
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
                    let rebuilt_cb = {
                        let mut st = state.lock();
                        st.chunks = rebuilt.clone();
                        st.downloaded_bytes = keep_prefix;
                        rebuilt
                    };
                    if let Some(ref cb) = opts.on_progress {
                        cb(ProgressUpdate {
                            downloaded_bytes: keep_prefix,
                            total_bytes: mc_total,
                            speed_bps: 0.0,
                            eta_seconds: 0,
                            chunks: rebuilt_cb,
                        });
                    }
                    cur_chunks = next_chunks;
                    sleep_interruptible_notify(
                        Duration::from_millis(350),
                        &opts.pause_token,
                        &opts.cancel_token,
                        opts.pause_notify.as_ref(),
                        opts.cancel_notify.as_ref(),
                        None,
                    )
                    .await;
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
                    safe_unlink_async(&mc_part).await.map_err(|e| {
                        NetError::Other(format!("Failed to unlink preallocated part: {e}"))
                    })?;
                }
                let cur_total = {
                    let mut st = state.lock();
                    st.chunks.clear();
                    st.downloaded_bytes = keep_prefix;
                    if !ds.preserve_range {
                        st.supports_range = false;
                        st.etag.clear();
                        st.last_modified.clear();
                    }
                    super::emit_http_metadata(opts, &st);
                    st.total_bytes
                };
                if let Some(ref cb) = opts.on_progress {
                    cb(ProgressUpdate {
                        downloaded_bytes: keep_prefix,
                        total_bytes: cur_total,
                        speed_bps: 0.0,
                        eta_seconds: 0,
                        chunks: Vec::new(),
                    });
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

/// Partition `total_bytes` into contiguous, non-overlapping byte chunks using boundary
/// distribution so `total_bytes < num_chunks` never underflows and empty slices are skipped.
pub(super) fn build_initial_chunks(total_bytes: u64, num_chunks: usize) -> Vec<ChunkState> {
    if total_bytes == 0 {
        return Vec::new();
    }
    let effective = num_chunks.max(1);
    let mut init = Vec::with_capacity(effective.min(total_bytes as usize));
    let mut chunk_id = 0u32;
    for idx in 0..effective {
        let start = ((idx as u128 * total_bytes as u128) / effective as u128) as u64;
        let next_start = (((idx + 1) as u128 * total_bytes as u128) / effective as u128) as u64;
        if next_start <= start {
            continue;
        }
        init.push(ChunkState {
            id: chunk_id,
            start,
            end: next_start - 1,
            current: start,
        });
        chunk_id += 1;
    }
    init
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

    let saved_chunks = state.lock().chunks.clone();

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
        if total_bytes == 0 {
            return Err(MultiChunkErr::Net(NetError::Other(
                "Multi-chunk transfer requires non-zero total_bytes".into(),
            )));
        }
        let init = build_initial_chunks(total_bytes, num_chunks);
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

    if !reuse_chunks && let Some(ref cb) = opts.on_progress {
        // Persist initial chunk layout before extending `.aetherpart` to `total_bytes` so a
        // crash during or right after preallocation never leaves a full-length zero file
        // without chunk metadata.
        cb(ProgressUpdate {
            downloaded_bytes: 0,
            total_bytes,
            speed_bps: 0.0,
            eta_seconds: 0,
            chunks: chunks.clone(),
        });
    }

    if let Err(e) = fast_preallocate_async(&file, total_bytes, false).await {
        if !reuse_chunks {
            let _ = file.set_len(0);
            drop(file);
            let _ = safe_unlink_async(part_path).await;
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
        while coord.incomplete_chunk_count() < num_chunks && coord.alive_worker_count() < num_chunks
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
    let ua_hint = extract_user_agent(extra_headers);
    let base_hdrs = build_request_headers(url, extra_headers);

    // Share ONE pooled `force_http1: true` `wreq::Client` across all workers: in wreq 0.16.5,
    // HTTP/1.1 uses `Reservation::Unique`, so N concurrent requests genuinely open N independent
    // TCP sockets while reusing BoringSSL SSL_CTX, TLS 1.3 session tickets, and keep-alive pools!
    let active_initial = initial_workers.len();
    let shared_worker_client = make_worker_http1_client(
        url,
        &opts.route,
        Duration::from_secs(10),
        use_chrome,
        ua_hint,
    )
    .map_err(MultiChunkErr::Net)?;

    let abort_ev = Arc::new(AtomicBool::new(false));
    let downshift_ev = Arc::new(AtomicBool::new(false));
    let stop_any = Arc::new(AtomicBool::new(false));
    let downshift_meta = Arc::new(Mutex::new(DownshiftSignal {
        status_code: 0,
        preserve_range: true,
        if_range_mismatch: false,
        all_workers_failed_403: false,
        new_total_bytes: 0,
        new_etag: String::new(),
        new_last_modified: String::new(),
    }));
    let healthy_workers = Arc::new(Mutex::new(HashSet::<usize>::new()));
    let healthy_worker_count = Arc::new(AtomicUsize::new(0));
    let healthy_notify = Arc::new(Notify::new());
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
    let transfer_started = Instant::now();
    let last_report_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));

    let mut handles = Vec::with_capacity(active_initial);

    for worker_id in initial_workers {
        let client = shared_worker_client.clone();
        let file = file.clone();
        let coord = coord.clone();
        let state = state.clone();
        let meter = meter.clone();
        let base_hdrs = base_hdrs.clone();
        let url = url.to_string();
        let proxy_url = if is_loopback_url(&url) {
            None
        } else {
            opts.route.proxy_url.clone()
        };
        let limiter = opts.limiter.clone();
        let pause_tok = opts.pause_token.clone();
        let cancel_tok = opts.cancel_token.clone();
        let pause_notify = opts.pause_notify.clone();
        let cancel_notify = opts.cancel_notify.clone();
        let abort_ev = abort_ev.clone();
        let downshift_ev = downshift_ev.clone();
        let stop_any = stop_any.clone();
        let downshift_meta = downshift_meta.clone();
        let healthy_workers = healthy_workers.clone();
        let healthy_worker_count = healthy_worker_count.clone();
        let healthy_notify = healthy_notify.clone();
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
        let last_report_ms = last_report_ms.clone();
        let on_progress = opts.on_progress.clone();
        let on_metadata = opts.on_metadata.clone();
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

            let signal_abort = || {
                abort_ev.store(true, Ordering::Release);
                stop_any.store(true, Ordering::Release);
                coord.notify_all();
            };

            let mut cur_chunk = Some(worker_id);
            let mut worker_err: Option<NetError> = None;
            // Allocate double-buffering write buffers ONCE per worker across all chunks/retries
            let mut wbuf = Vec::with_capacity(HTTP_SLICE_MAX);
            let mut spare_buf = Vec::with_capacity(HTTP_SLICE_MAX);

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
                    // Send If-Range on EVERY ranged request once a validator is known!
                    let sent_if_range_val = {
                        let st = state.lock();
                        if !st.etag.is_empty() {
                            st.etag.clone()
                        } else {
                            st.last_modified.clone()
                        }
                    };
                    if !sent_if_range_val.is_empty() {
                        req_hdrs.insert("If-Range".into(), sent_if_range_val.clone());
                    }

                    let mut marked_healthy = false;
                    // Bound header-wait timeout once >= 1 peer is already healthy so hung
                    // handshakes yield fast instead of stalling for the full socket timeout!
                    let hw_before = healthy_worker_count.load(Ordering::Relaxed);
                    let hdr_timeout = if hw_before >= 1 {
                        Some(dynamic_stall_timeout(hw_before + 1))
                    } else {
                        None
                    };

                    let resp_res = match wait_or_cancel(
                        send_with_redirects_guarded(
                            &client,
                            Method::GET,
                            &url,
                            &req_hdrs,
                            true,
                            proxy_url.as_deref(),
                            None,
                            redirect_hop_guard.as_deref(),
                        ),
                        hdr_timeout,
                        &pause_tok,
                        &cancel_tok,
                        pause_notify.as_ref(),
                        cancel_notify.as_ref(),
                        Some(&stop_any),
                    )
                    .await
                    {
                        StopOrTimeout::Ready(r) => r,
                        StopOrTimeout::Stopped => break,
                        StopOrTimeout::TimedOut => Err(NetError::Stalled(format!(
                            "Chunk {chunk_idx} header wait stalled ({}s timeout)",
                            hdr_timeout.map(|d| d.as_secs()).unwrap_or(0)
                        ))),
                    };

                    let rr = match resp_res {
                        Ok(r) => r,
                        Err(e) if e.is_permanent() || e.is_proxy_transport() => {
                            signal_abort();
                            worker_err = Some(e);
                            break;
                        }
                        Err(e) => {
                            let has_healthy = !ever_healthy.lock().is_empty();
                            if has_healthy
                                && !chunk_stop()
                                && coord.yield_chunk_to_peer(worker_id, chunk_idx, true)
                            {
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
                                signal_abort();
                                worker_err = Some(e);
                                break;
                            }
                            sleep_interruptible_notify(
                                Duration::from_secs(attempt as u64),
                                &pause_tok,
                                &cancel_tok,
                                pause_notify.as_ref(),
                                cancel_notify.as_ref(),
                                Some(&stop_any),
                            )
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
                        let ra = hdrs
                            .get(http::header::RETRY_AFTER)
                            .and_then(|v| v.to_str().ok());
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
                                sleep_interruptible_notify(
                                    Duration::from_secs_f64(wait_s),
                                    &pause_tok,
                                    &cancel_tok,
                                    pause_notify.as_ref(),
                                    cancel_notify.as_ref(),
                                    Some(&stop_any),
                                )
                                .await;
                                continue;
                            }
                            if coord.yield_chunk_to_peer(worker_id, chunk_idx, has_healthy) {
                                hit_cap.store(true, Ordering::Release);
                                yielded = true;
                                break;
                            }
                        }
                        signal_abort();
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
                        if (was_self_ok || sole_survivor) && steal_retry < max_sr && !chunk_stop() {
                            steal_retry += 1;
                            sleep_interruptible_notify(
                                Duration::from_millis(80 * steal_retry as u64),
                                &pause_tok,
                                &cancel_tok,
                                pause_notify.as_ref(),
                                cancel_notify.as_ref(),
                                Some(&stop_any),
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
                            if !all_rej {
                                let notified = first_206_notify.notified();
                                tokio::pin!(notified);
                                notified.as_mut().enable();
                                if !first_206_flag.load(Ordering::Acquire) {
                                    let _ = wait_or_cancel(
                                        notified,
                                        Some(Duration::from_millis(350)),
                                        &pause_tok,
                                        &cancel_tok,
                                        pause_notify.as_ref(),
                                        cancel_notify.as_ref(),
                                        Some(&stop_any),
                                    )
                                    .await;
                                }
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
                            sleep_interruptible_notify(
                                Duration::from_millis(100 * sole_retry as u64),
                                &pause_tok,
                                &cancel_tok,
                                pause_notify.as_ref(),
                                cancel_notify.as_ref(),
                                Some(&stop_any),
                            )
                            .await;
                            continue;
                        }

                        if !downshift_ev.swap(true, Ordering::AcqRel) {
                            let mut dm = downshift_meta.lock();
                            dm.status_code = status;
                            dm.preserve_range = true;
                            dm.all_workers_failed_403 = status == 403
                                && !now_any_ok
                                && rejected_workers.lock().len() >= active_initial.max(1);
                        }
                        stop_any.store(true, Ordering::Release);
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
                            signal_abort();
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
                        && (pos > 0 || end < total_bytes - 1 || !sent_if_range_val.is_empty())
                    {
                        if !downshift_ev.swap(true, Ordering::AcqRel) {
                            let mut dm = downshift_meta.lock();
                            let new_total = hdrs
                                .get(http::header::CONTENT_LENGTH)
                                .and_then(|v| v.to_str().ok())
                                .and_then(|s| s.trim().parse::<u64>().ok())
                                .unwrap_or(0);
                            let new_etag = hdrs
                                .get(http::header::ETAG)
                                .and_then(|v| v.to_str().ok())
                                .and_then(parse_strong_etag)
                                .unwrap_or_default();
                            let new_lm = hdrs
                                .get(http::header::LAST_MODIFIED)
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.trim().to_string())
                                .unwrap_or_default();
                            // If we sent If-Range and server returned 200 with the exact same
                            // validator and total size, the server ignored Range rather than
                            // signaling a mutated file.
                            let same_file_range_ignored = !sent_if_range_val.is_empty()
                                && ((new_etag == sent_if_range_val && !new_etag.is_empty())
                                    || (!new_lm.is_empty()
                                        && !http_last_modified_mismatch(
                                            &sent_if_range_val,
                                            &new_lm,
                                        )))
                                && (new_total == 0 || new_total == total_bytes);
                            let is_ir_200 =
                                !sent_if_range_val.is_empty() && !same_file_range_ignored;
                            dm.status_code = 200;
                            dm.if_range_mismatch = is_ir_200;
                            dm.preserve_range = is_ir_200;
                            if is_ir_200 {
                                dm.new_total_bytes = new_total;
                                dm.new_etag = new_etag;
                                dm.new_last_modified = new_lm;
                            }
                        }
                        stop_any.store(true, Ordering::Release);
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
                        stop_any.store(true, Ordering::Release);
                        coord.notify_all();
                        break;
                    }

                    if status == 407 && proxy_url.is_some() {
                        signal_abort();
                        worker_err = Some(NetError::ProxyTransport(
                            "HTTP 407 Proxy Authentication Required".into(),
                        ));
                        break;
                    }
                    if matches!(status, 400 | 401 | 404 | 410 | 451) {
                        signal_abort();
                        worker_err = Some(NetError::permanent_http(
                            status,
                            format!("HTTP {status} on chunk {chunk_idx}"),
                        ));
                        break;
                    }
                    if status != 200 && status != 206 {
                        signal_abort();
                        worker_err = Some(NetError::Other(format!(
                            "HTTP {status} on chunk {chunk_idx}"
                        )));
                        break;
                    }

                    // If an intermediary force-compressed a Range/206 response (ignoring
                    // Accept-Encoding: identity), compressed wire offsets do NOT match
                    // plaintext file offsets — downshift cleanly to single-stream from byte 0!
                    match parse_content_encoding_chain(hdrs) {
                        Ok(chain) if chain.is_empty() => {}
                        Ok(_) => {
                            if !downshift_ev.swap(true, Ordering::AcqRel) {
                                let mut dm = downshift_meta.lock();
                                dm.status_code = status;
                                dm.preserve_range = false;
                            }
                            stop_any.store(true, Ordering::Release);
                            coord.notify_all();
                            break;
                        }
                        Err(enc_err) => {
                            signal_abort();
                            worker_err = Some(enc_err);
                            break;
                        }
                    }

                    // Strict 206 Content-Range start & total verification + strong ETag validation!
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
                            stop_any.store(true, Ordering::Release);
                            coord.notify_all();
                            break;
                        };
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
                        if let Some(cr_tot) = cr_tot_opt
                            && total_bytes > 0
                            && cr_tot != total_bytes
                        {
                            if !downshift_ev.swap(true, Ordering::AcqRel) {
                                let mut dm = downshift_meta.lock();
                                dm.status_code = 206;
                                dm.if_range_mismatch = true;
                                dm.preserve_range = true;
                                dm.new_total_bytes = cr_tot;
                                dm.new_etag = resp_etag;
                                dm.new_last_modified = resp_lm;
                            }
                            stop_any.store(true, Ordering::Release);
                            coord.notify_all();
                            break;
                        }
                        if cr_start != pos {
                            if !downshift_ev.swap(true, Ordering::AcqRel) {
                                let mut dm = downshift_meta.lock();
                                dm.status_code = 206;
                                dm.preserve_range = false;
                            }
                            stop_any.store(true, Ordering::Release);
                            coord.notify_all();
                            break;
                        }
                        // Capture first strong ETag / Last-Modified and abort with clean restart
                        // if workers ever receive different strong ETags or Last-Modified values on HTTP 206!
                        let (validator_mismatch, meta_update_val) = {
                            let mut st = state.lock();
                            let etag_diff = !st.etag.is_empty()
                                && !resp_etag.is_empty()
                                && st.etag != resp_etag;
                            let lm_diff = (st.etag.is_empty() || resp_etag.is_empty())
                                && !st.last_modified.is_empty()
                                && !resp_lm.is_empty()
                                && http_last_modified_mismatch(&st.last_modified, &resp_lm);
                            if etag_diff || lm_diff {
                                (true, None)
                            } else {
                                let mut changed = false;
                                if st.etag.is_empty() && !resp_etag.is_empty() {
                                    st.etag = resp_etag.clone();
                                    changed = true;
                                }
                                if st.last_modified.is_empty() && !resp_lm.is_empty() {
                                    st.last_modified = resp_lm.clone();
                                    changed = true;
                                }
                                let upd = if changed && on_metadata.is_some() {
                                    Some(super::MetadataUpdate {
                                        filename: (!st.filename.is_empty())
                                            .then(|| st.filename.clone()),
                                        final_url: (!st.final_url.is_empty())
                                            .then(|| st.final_url.clone()),
                                        total_bytes: (st.total_bytes > 0).then_some(st.total_bytes),
                                        supports_range: Some(st.supports_range),
                                        etag: Some(st.etag.clone()),
                                        last_modified: Some(st.last_modified.clone()),
                                    })
                                } else {
                                    None
                                };
                                (false, upd)
                            }
                        };
                        if let (Some(cb), Some(upd)) = (&on_metadata, meta_update_val) {
                            cb(upd);
                        }
                        if validator_mismatch {
                            if !downshift_ev.swap(true, Ordering::AcqRel) {
                                let mut dm = downshift_meta.lock();
                                dm.status_code = 206;
                                dm.if_range_mismatch = true;
                                dm.preserve_range = true;
                                dm.new_total_bytes = cr_tot_opt.unwrap_or(total_bytes);
                                dm.new_etag = resp_etag;
                                dm.new_last_modified = resp_lm;
                            }
                            stop_any.store(true, Ordering::Release);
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
                            healthy_worker_count.store(hlen, Ordering::Release);
                            peak_healthy.fetch_max(hlen, Ordering::Relaxed);
                        }
                        healthy_notify.notify_waiters();
                        ever_healthy.lock().insert(worker_id);
                        let is_first = !first_206_flag.swap(true, Ordering::AcqRel);
                        first_206_notify.notify_waiters();
                        let first_206_meta = {
                            let mut st = state.lock();
                            let mut changed = !st.supports_range;
                            st.supports_range = true;
                            if is_first && !rr.final_url.is_empty() && st.final_url != rr.final_url
                            {
                                st.final_url = rr.final_url.clone();
                                changed = true;
                            }
                            if changed && on_metadata.is_some() {
                                Some(super::MetadataUpdate {
                                    filename: (!st.filename.is_empty())
                                        .then(|| st.filename.clone()),
                                    final_url: (!st.final_url.is_empty())
                                        .then(|| st.final_url.clone()),
                                    total_bytes: (st.total_bytes > 0).then_some(st.total_bytes),
                                    supports_range: Some(st.supports_range),
                                    etag: Some(st.etag.clone()),
                                    last_modified: Some(st.last_modified.clone()),
                                })
                            } else {
                                None
                            }
                        };
                        if let (Some(cb), Some(upd)) = (&on_metadata, first_206_meta) {
                            cb(upd);
                        }
                        marked_healthy = true;
                    }

                    let mut skip_bytes = if status == 200 { pos } else { 0 };
                    wbuf.clear();
                    let mut pipe = ChunkWritePipeline::new(
                        Arc::clone(&coord),
                        Arc::clone(&file),
                        chunk_idx,
                        pos,
                        end,
                        std::mem::take(&mut spare_buf),
                    );
                    let mut last_flush = Instant::now();
                    let mut cached_bver = coord.bisect_version();
                    let mut stream = rr.response.bytes_stream();
                    let mut stream_err: Option<NetError> = None;

                    // Hoist stop_fut & reusable stall timer OUTSIDE the per-packet streaming loop!
                    let stop_fut = wait_for_stop_signal(
                        &pause_tok,
                        &cancel_tok,
                        pause_notify.as_ref(),
                        cancel_notify.as_ref(),
                        Some(&stop_any),
                    );
                    tokio::pin!(stop_fut);
                    let mut last_data_at = tokio::time::Instant::now();
                    let init_timeout =
                        dynamic_stall_timeout(healthy_worker_count.load(Ordering::Relaxed));
                    let mut armed_deadline = last_data_at + init_timeout;
                    let stall_sleep = tokio::time::sleep_until(armed_deadline);
                    tokio::pin!(stall_sleep);

                    let mut head_inspect_cb = |prev_pos: u64, written: &[u8]| {
                        if chunk_idx == 0 && !head_done.load(Ordering::Relaxed) && prev_pos < 8192 {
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
                    };

                    while !chunk_stop() {
                        let next_item = loop {
                            let stall_peers = healthy_worker_count.load(Ordering::Relaxed);
                            let stall_timeout = dynamic_stall_timeout(stall_peers);
                            let desired_dl = last_data_at + stall_timeout;
                            if desired_dl < armed_deadline {
                                armed_deadline = desired_dl;
                                stall_sleep.as_mut().reset(armed_deadline);
                            }
                            if stall_peers > 1 {
                                tokio::select! {
                                    biased;
                                    _ = &mut stop_fut => break None,
                                    item = stream.next() => {
                                        let now_t = tokio::time::Instant::now();
                                        last_data_at = now_t;
                                        let next_dl = now_t + stall_timeout;
                                        if next_dl.saturating_duration_since(armed_deadline)
                                            >= Duration::from_millis(250)
                                        {
                                            armed_deadline = next_dl;
                                            stall_sleep.as_mut().reset(armed_deadline);
                                        }
                                        break Some(item);
                                    }
                                    _ = &mut stall_sleep => {
                                        let now_t = tokio::time::Instant::now();
                                        let eff_t = dynamic_stall_timeout(
                                            healthy_worker_count.load(Ordering::Relaxed),
                                        );
                                        let actual_dl = last_data_at + eff_t;
                                        if now_t >= actual_dl {
                                            stream_err = Some(NetError::Stalled(format!(
                                                "Chunk {chunk_idx} stalled ({}s timeout)",
                                                eff_t.as_secs()
                                            )));
                                            break None;
                                        }
                                        armed_deadline = actual_dl;
                                        stall_sleep.as_mut().reset(armed_deadline);
                                    }
                                }
                            } else {
                                // Solo startup path: register peer_notified before re-checking atomic count
                                let peer_notified = healthy_notify.notified();
                                tokio::pin!(peer_notified);
                                peer_notified.as_mut().enable();
                                if healthy_worker_count.load(Ordering::Acquire) > 1 {
                                    continue;
                                }
                                tokio::select! {
                                    biased;
                                    _ = &mut stop_fut => break None,
                                    item = stream.next() => {
                                        let now_t = tokio::time::Instant::now();
                                        last_data_at = now_t;
                                        let next_dl = now_t + stall_timeout;
                                        if next_dl.saturating_duration_since(armed_deadline)
                                            >= Duration::from_millis(250)
                                        {
                                            armed_deadline = next_dl;
                                            stall_sleep.as_mut().reset(armed_deadline);
                                        }
                                        break Some(item);
                                    }
                                    _ = &mut stall_sleep => {
                                        let now_t = tokio::time::Instant::now();
                                        let eff_t = dynamic_stall_timeout(
                                            healthy_worker_count.load(Ordering::Relaxed),
                                        );
                                        let actual_dl = last_data_at + eff_t;
                                        if now_t >= actual_dl {
                                            stream_err = Some(NetError::Stalled(format!(
                                                "Chunk {chunk_idx} stalled ({}s timeout)",
                                                eff_t.as_secs()
                                            )));
                                            break None;
                                        }
                                        armed_deadline = actual_dl;
                                        stall_sleep.as_mut().reset(armed_deadline);
                                    }
                                    _ = &mut peer_notified => continue,
                                }
                            }
                        };
                        let Some(Some(item)) = next_item else {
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
                            pipe.set_cur_end(end);
                            cached_bver = cur_bv;
                        }
                        let buffered_pos = pipe.logical_pos() + wbuf.len() as u64;
                        if buffered_pos > end {
                            break;
                        }
                        let rem = (end - buffered_pos).saturating_add(1);
                        let take = (slice.len() as u64).min(rem) as usize;
                        if take == 0 {
                            break;
                        }

                        if limiter.is_throttled() {
                            limiter.consume_async(take as u64, chunk_stop).await;
                            last_data_at = tokio::time::Instant::now();
                            let next_dl = last_data_at
                                + dynamic_stall_timeout(
                                    healthy_worker_count.load(Ordering::Relaxed),
                                );
                            if next_dl.saturating_duration_since(armed_deadline)
                                >= Duration::from_millis(250)
                            {
                                armed_deadline = next_dl;
                                stall_sleep.as_mut().reset(armed_deadline);
                            }
                            if chunk_stop() {
                                break;
                            }
                        }

                        wbuf.extend_from_slice(&slice[..take]);
                        let transferred =
                            pipe.logical_pos().saturating_sub(c_start) + wbuf.len() as u64;
                        let flush_thresh = limiter.effective_flush_bytes(transferred);
                        let flush_interval = if limiter.is_throttled() {
                            Duration::from_millis(100)
                        } else {
                            Duration::from_millis(250)
                        };
                        if wbuf.len() >= flush_thresh
                            || last_flush.elapsed() >= flush_interval
                            || pipe.logical_pos() + wbuf.len() as u64 > end
                        {
                            let flush_res = pipe
                                .submit_and_drain(
                                    &mut wbuf,
                                    Some(&meter),
                                    Some(&mut head_inspect_cb),
                                )
                                .await;
                            match flush_res {
                                Ok((new_pos, new_end, finished)) => {
                                    pos = new_pos;
                                    end = new_end;
                                    last_flush = Instant::now();
                                    if chunk_idx == 0
                                        && pipe.committed_pos() >= 8192u64.min(total_bytes)
                                        && tail_ready.load(Ordering::Relaxed)
                                        && !tail_done.swap(true, Ordering::AcqRel)
                                    {
                                        check_file_tail_encryption_async(
                                            Arc::clone(&file),
                                            total_bytes,
                                            &state,
                                            &on_enc,
                                        )
                                        .await;
                                    }
                                    let now_ms = transfer_started.elapsed().as_millis() as u64;
                                    let prev_ms = last_report_ms.load(Ordering::Relaxed);
                                    let should_emit = finished
                                        || (now_ms.saturating_sub(prev_ms) >= 120
                                            && last_report_ms
                                                .compare_exchange(
                                                    prev_ms,
                                                    now_ms,
                                                    Ordering::AcqRel,
                                                    Ordering::Relaxed,
                                                )
                                                .is_ok());
                                    if should_emit {
                                        if finished {
                                            last_report_ms.store(now_ms, Ordering::Relaxed);
                                        }
                                        if let Some(ref cb) = on_progress {
                                            let (snap, done) =
                                                coord.snapshot_chunks_and_downloaded();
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
                                                chunks: snap,
                                            });
                                        }
                                    }
                                    if finished && end < req_end {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    signal_abort();
                                    stream_err = Some(e);
                                    break;
                                }
                            }
                        } else if let Some(ref cb) = on_progress {
                            let now_ms = transfer_started.elapsed().as_millis() as u64;
                            let prev_ms = last_report_ms.load(Ordering::Relaxed);
                            if now_ms.saturating_sub(prev_ms) >= 120
                                && last_report_ms
                                    .compare_exchange(
                                        prev_ms,
                                        now_ms,
                                        Ordering::AcqRel,
                                        Ordering::Relaxed,
                                    )
                                    .is_ok()
                            {
                                let (snap, committed_done) = coord.snapshot_chunks_and_downloaded();
                                let ui_done = committed_done
                                    .saturating_add(wbuf.len() as u64)
                                    .min(total_bytes);
                                let bps = meter.lock().sample();
                                let eta = if total_bytes > ui_done && bps > 1.0 {
                                    ((total_bytes - ui_done) as f64 / bps) as u64
                                } else {
                                    0
                                };
                                cb(ProgressUpdate {
                                    downloaded_bytes: ui_done,
                                    total_bytes,
                                    speed_bps: bps,
                                    eta_seconds: eta,
                                    chunks: snap,
                                });
                            }
                        }
                    }

                    // Always drain any in-flight write + flush residual wbuf with head inspection!
                    match pipe
                        .flush_all(&mut wbuf, Some(&meter), Some(&mut head_inspect_cb))
                        .await
                    {
                        Ok((new_pos, _, _)) => {
                            pos = new_pos;
                        }
                        Err(e) => {
                            signal_abort();
                            merge_stream_flush_error(&mut stream_err, e);
                        }
                    }
                    spare_buf = pipe.into_spare_buf();

                    if chunk_idx == 0
                        && pos >= 8192u64.min(total_bytes)
                        && tail_ready.load(Ordering::Relaxed)
                        && !tail_done.swap(true, Ordering::AcqRel)
                    {
                        check_file_tail_encryption_async(
                            Arc::clone(&file),
                            total_bytes,
                            &state,
                            &on_enc,
                        )
                        .await;
                    }

                    if let Some(e) = stream_err {
                        if marked_healthy {
                            let mut hw = healthy_workers.lock();
                            hw.remove(&worker_id);
                            healthy_worker_count.store(hw.len(), Ordering::Release);
                        }
                        if e.is_permanent() || e.is_proxy_transport() {
                            signal_abort();
                            worker_err = Some(e);
                            break;
                        }
                        if chunk_stop() {
                            worker_err = Some(e);
                            break;
                        }
                        // On a straggler stall while healthy peers are alive, yield immediately
                        // so a fast peer takes over the stalled range without burning retries!
                        if e.is_stalled() {
                            let has_healthy_peers = !ever_healthy.lock().is_empty()
                                && coord.has_other_alive_workers(worker_id);
                            if coord.yield_chunk_to_peer(worker_id, chunk_idx, has_healthy_peers) {
                                yielded = true;
                                break;
                            }
                        }
                        attempt += 1;
                        if attempt > MAX_CHUNK_RETRIES {
                            let has_healthy = !ever_healthy.lock().is_empty();
                            if coord.yield_chunk_to_peer(worker_id, chunk_idx, has_healthy) {
                                yielded = true;
                                break;
                            }
                            signal_abort();
                            worker_err = Some(e);
                            break;
                        }
                        sleep_interruptible_notify(
                            Duration::from_secs(attempt as u64),
                            &pause_tok,
                            &cancel_tok,
                            pause_notify.as_ref(),
                            cancel_notify.as_ref(),
                            Some(&stop_any),
                        )
                        .await;
                        continue;
                    }

                    end = coord.chunk_end(chunk_idx);
                    if pos <= end && !chunk_stop() {
                        if marked_healthy {
                            let mut hw = healthy_workers.lock();
                            hw.remove(&worker_id);
                            healthy_worker_count.store(hw.len(), Ordering::Release);
                        }
                        // Yield premature EOF to healthy peers before aborting!
                        let has_healthy_peers = !ever_healthy.lock().is_empty()
                            && coord.has_other_alive_workers(worker_id);
                        attempt += 1;
                        if attempt > MAX_CHUNK_RETRIES {
                            if coord.yield_chunk_to_peer(worker_id, chunk_idx, has_healthy_peers) {
                                yielded = true;
                                break;
                            }
                            signal_abort();
                            worker_err = Some(NetError::Other(format!(
                                "Incomplete chunk {chunk_idx} ({} / {} bytes)",
                                pos.saturating_sub(c_start),
                                end.saturating_sub(c_start) + 1
                            )));
                            break;
                        }
                        if has_healthy_peers
                            && attempt >= 2
                            && coord.yield_chunk_to_peer(worker_id, chunk_idx, true)
                        {
                            yielded = true;
                            break;
                        }
                        sleep_interruptible_notify(
                            Duration::from_secs(attempt as u64),
                            &pause_tok,
                            &cancel_tok,
                            pause_notify.as_ref(),
                            cancel_notify.as_ref(),
                            Some(&stop_any),
                        )
                        .await;
                        continue;
                    }

                    if end == total_bytes - 1 && pos > end {
                        tail_ready.store(true, Ordering::Release);
                        let c0_cur = coord.chunk_bounds(0).map(|(_, _, cur)| cur).unwrap_or(0);
                        if c0_cur >= 8192u64.min(total_bytes)
                            && !tail_done.swap(true, Ordering::AcqRel)
                        {
                            check_file_tail_encryption_async(
                                Arc::clone(&file),
                                total_bytes,
                                &state,
                                &on_enc,
                            )
                            .await;
                        }
                    }
                    break;
                }

                if yielded || worker_err.is_some() || chunk_stop() {
                    break;
                }

                let wait_peers = ever_healthy.lock().contains(&worker_id);
                let (next_idx, bisect_snap, bisect_done) = coord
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
                // Persist bisected chunk bounds promptly through shared state & progress callback
                if let Some(snap) = bisect_snap {
                    state.lock().chunks = snap.clone();
                    if let Some(ref cb) = on_progress {
                        last_report_ms.store(
                            transfer_started.elapsed().as_millis() as u64,
                            Ordering::Relaxed,
                        );
                        let bps = meter.lock().sample();
                        let eta = if total_bytes > bisect_done && bps > 1.0 {
                            ((total_bytes - bisect_done) as f64 / bps) as u64
                        } else {
                            0
                        };
                        cb(ProgressUpdate {
                            downloaded_bytes: bisect_done,
                            total_bytes,
                            speed_bps: bps,
                            eta_seconds: eta,
                            chunks: snap,
                        });
                    }
                }
                cur_chunk = next_idx;
            }

            {
                let mut hw = healthy_workers.lock();
                hw.remove(&worker_id);
                healthy_worker_count.store(hw.len(), Ordering::Release);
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

    let (final_snap, final_done) = coord.snapshot_chunks_and_downloaded();
    {
        let mut st = state.lock();
        st.chunks = final_snap.clone();
        st.downloaded_bytes = final_done;
    }
    if let Some(ref cb) = opts.on_progress {
        cb(ProgressUpdate {
            downloaded_bytes: final_done,
            total_bytes,
            speed_bps: 0.0,
            eta_seconds: 0,
            chunks: final_snap,
        });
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
