// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

//! Mode B: Stream-First dynamic mid-stream splitting HTTP downloader.
//!
//! Starts streaming immediately on Connection 0 (never wasting single-use download tokens),
//! probes Range support from the tail in the background, and spawns independent HTTP/1.1
//! middle/stealer workers when the server honors concurrent Range slices.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aether_core::fs_io::{
    ensure_disk_space, fast_preallocate_async, is_enospc, unique_target_filename, win_long_fs_path,
};
use aether_core::models::ChunkState;
use aether_core::quotas::parse_retry_after_header;
use aether_core::security::is_loopback_url;
use futures::StreamExt;
use http::Method;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::chunk_pool::{ChunkPoolCoordinator, DynamicSplitPlan};
use crate::client::{
    is_chrome_tls_host, map_wreq_error, parse_content_disposition, parse_content_range,
    parse_strong_etag, send_with_redirects_guarded, StreamDecompressor,
};
use crate::limiter::SpeedMeter;
use crate::{
    NetError, NetResult, CHUNK_THRESHOLD_BYTES, HOST_CAP_TTL_SECONDS, HTTP_SLICE_MAX, MAX_CHUNKS,
    MAX_CHUNK_RETRIES,
};

use super::{
    build_post_redirect_headers, build_request_headers, check_archive_encryption_and_notify,
    collect_stream_first_errors, dynamic_stall_timeout, extract_user_agent, fire_verdict,
    is_strict_single_conn_host, make_worker_http1_client, merge_stream_flush_error,
    read_html_snippet, resolve_stream_first_fatal_or_stop, sleep_interruptible_notify, url_host,
    validate_refreshed_http_url, wait_or_cancel, HttpDownloadOptions, ProgressUpdate,
    RuntimeHostCapTable, SharedTransferState, StopOrTimeout,
};

pub(super) enum StreamFirstHandoff {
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

pub(super) fn resolve_stream_first_total_bytes(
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
        // RFC 9110 §14.4: `bytes 0-N/*` means the complete representation length is unknown,
        // NOT equal to `content_length` (which is only the partial slice length).
        Ok(cr_tot_opt.filter(|&t| t > 0).unwrap_or(0))
    } else {
        Ok(content_length)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_stream_first_http(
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
    let ua_hint = extract_user_agent(&extra_headers);
    let mut client0 =
        make_worker_http1_client(&url, &opts.route, conn_timeout, use_chrome, ua_hint.clone())?;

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
        let send_res = match wait_or_cancel(
            send_with_redirects_guarded(
                &client0,
                Method::GET,
                &url,
                &req_hdrs,
                true,
                proxy_url.as_deref(),
                None,
                opts.redirect_hop_guard.as_deref(),
            ),
            None,
            &opts.pause_token,
            &opts.cancel_token,
            opts.pause_notify.as_ref(),
            opts.cancel_notify.as_ref(),
            None,
        )
        .await
        {
            StopOrTimeout::Ready(r) => r,
            StopOrTimeout::Stopped | StopOrTimeout::TimedOut => {
                return Err(if opts.cancel_token.load(Ordering::Relaxed) {
                    NetError::Cancelled
                } else {
                    NetError::Paused
                });
            }
        };

        let rr = match send_res {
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
                sleep_interruptible_notify(
                    Duration::from_millis(1500 * attempt as u64),
                    &opts.pause_token,
                    &opts.cancel_token,
                    opts.pause_notify.as_ref(),
                    opts.cancel_notify.as_ref(),
                    None,
                )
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
            let ra = hdrs
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok());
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
            let ra = hdrs
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok());
            let (wait_s, exact) = parse_retry_after_header(mtl, ra);
            if exact && wait_s < 60.0 && burst_429 < 2 {
                burst_429 += 1;
                sleep_interruptible_notify(
                    Duration::from_secs_f64(wait_s),
                    &opts.pause_token,
                    &opts.cancel_token,
                    opts.pause_notify.as_ref(),
                    opts.cancel_notify.as_ref(),
                    None,
                )
                .await;
                continue;
            }
            return Err(NetError::QuotaCooldown {
                wait_seconds: if exact { wait_s } else { 300.0 },
                exact,
                reason: "Host rate limit reached (HTTP 429)".into(),
            });
        }
        if matches!(status, 403 | 410)
            && !url_refreshed
            && !has_verdict
            && let Some(ref refresh_cb) = opts.on_refresh_url
            && let Some((nu, nh)) = refresh_cb().await
        {
            validate_refreshed_http_url(&opts.orig_url, &url, &nu)?;
            if let Some(ref guard) = opts.redirect_hop_guard {
                guard(&nu).map_err(NetError::ProxyRequired)?;
            }
            let prev_url = std::mem::replace(&mut url, nu);
            if is_loopback_url(&prev_url) != is_loopback_url(&url) {
                let use_chrome_next = opts.prefer_chrome_tls
                    || is_chrome_tls_host(&url)
                    || is_chrome_tls_host(&opts.orig_url);
                client0 = make_worker_http1_client(
                    &url,
                    &opts.route,
                    conn_timeout,
                    use_chrome_next,
                    extract_user_agent(&nh),
                )?;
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
            sleep_interruptible_notify(
                Duration::from_millis(1500 * attempt as u64),
                &opts.pause_token,
                &opts.cancel_token,
                opts.pause_notify.as_ref(),
                opts.cancel_notify.as_ref(),
                None,
            )
            .await;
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

        let mut decompressor = StreamDecompressor::from_headers(hdrs)?;
        let is_encoded_stream = decompressor.is_active();

        let stream_url = rr.final_url.clone();
        let content_length = if is_encoded_stream {
            // Compressed wire Content-Length does NOT equal decompressed file size
            0
        } else {
            hdrs.get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };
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
            if !is_encoded_stream && (ar_low.contains("bytes") || status == 206) {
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
        } else if is_encoded_stream {
            ensure_disk_space(&opts.save_dir, 16 * 1024 * 1024, None)
                .map_err(NetError::InsufficientDiskSpace)?;
        }

        let strict_host = is_strict_single_conn_host(opts, &stream_url);
        let ar_allows_probe = if strict_host {
            ar_low.contains("bytes")
        } else {
            !ar_low.contains("none")
        };
        let can_probe = !is_encoded_stream
            && max_chunks > 1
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
        let probe_settled_flag = Arc::new(AtomicBool::new(false));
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
        let stream_ua = extract_user_agent(&stream_hdrs);
        let stream_use_chrome = opts.prefer_chrome_tls
            || is_chrome_tls_host(&stream_url)
            || is_chrome_tls_host(&opts.orig_url);

        // Spawn helper closure giving EVERY dynamic worker its own independent HTTP/1.1 `wreq::Client`
        let spawn_range_worker = {
            let file = file.clone();
            let coord = coord.clone();
            let state = state.clone();
            let meter = meter.clone();
            let abort_ev = abort_ev.clone();
            let probe_rejected = probe_rejected.clone();
            let worker_errors = worker_errors.clone();
            let stream_url = stream_url.clone();
            let stream_hdrs = stream_hdrs.clone();
            let stream_ua = stream_ua.clone();
            let route = opts.route.clone();
            let proxy_url = if is_loopback_url(&stream_url) {
                None
            } else {
                opts.route.proxy_url.clone()
            };
            let limiter = opts.limiter.clone();
            let pause_tok = opts.pause_token.clone();
            let cancel_tok = opts.cancel_token.clone();
            let pause_notify = opts.pause_notify.clone();
            let cancel_notify = opts.cancel_notify.clone();
            let on_progress = opts.on_progress.clone();
            let last_report = last_report.clone();
            let redirect_hop_guard = opts.redirect_hop_guard.clone();
            let expect_file = opts.expect_file;
            let has_refresh_cb = opts.on_refresh_url.is_some();

            move |wid: usize, initial_cid: Option<usize>| -> tokio::task::JoinHandle<()> {
                let file = file.clone();
                let coord = coord.clone();
                let state = state.clone();
                let meter = meter.clone();
                let abort_ev = abort_ev.clone();
                let probe_rejected = probe_rejected.clone();
                let worker_errors = worker_errors.clone();
                let stream_url = stream_url.clone();
                let stream_hdrs = stream_hdrs.clone();
                let stream_ua = stream_ua.clone();
                let route = route.clone();
                let proxy_url = proxy_url.clone();
                let limiter = limiter.clone();
                let pause_tok = pause_tok.clone();
                let cancel_tok = cancel_tok.clone();
                let pause_notify = pause_notify.clone();
                let cancel_notify = cancel_notify.clone();
                let on_progress = on_progress.clone();
                let last_report = last_report.clone();
                let redirect_hop_guard = redirect_hop_guard.clone();

                tokio::spawn(async move {
                    let w_stop = || {
                        pause_tok.load(Ordering::Relaxed)
                            || cancel_tok.load(Ordering::Relaxed)
                            || abort_ev.load(Ordering::Relaxed)
                    };
                    let worker_client = match make_worker_http1_client(
                        &stream_url,
                        &route,
                        Duration::from_secs(10),
                        stream_use_chrome,
                        stream_ua,
                    ) {
                        Ok(c) => c,
                        Err(e) => {
                            worker_errors.lock().push(e);
                            abort_ev.store(true, Ordering::Release);
                            coord.notify_all();
                            coord.release_worker(wid);
                            return;
                        }
                    };

                    let mut c_idx = match initial_cid {
                        Some(id) => Some(id),
                        None => {
                            let (nxt, bisect_snap, bisect_done) = coord
                                .claim_next_chunk_async(
                                    wid,
                                    w_stop,
                                    || {
                                        !probe_rejected.load(Ordering::Relaxed)
                                            && !abort_ev.load(Ordering::Relaxed)
                                    },
                                    true,
                                )
                                .await;
                            if let Some(snap) = bisect_snap {
                                state.lock().chunks = snap.clone();
                                if let Some(ref cb) = on_progress {
                                    let mut lr = last_report.lock();
                                    *lr = Instant::now();
                                    drop(lr);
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
                            nxt
                        }
                    };

                    let mut wbuf = Vec::with_capacity(HTTP_SLICE_MAX);

                    while let Some(chunk_idx) = c_idx {
                        if w_stop() {
                            break;
                        }
                        let mut attempt_w = 0u32;
                        let mut yielded = false;
                        while let Some((c_start, mut end, mut pos)) = coord.chunk_bounds(chunk_idx)
                        {
                            if pos > end || w_stop() {
                                break;
                            }
                            let req_end = end;
                            let mut hdrs_w = stream_hdrs.clone();
                            hdrs_w.insert("Range".into(), format!("bytes={pos}-{req_end}"));
                            let send_w = match wait_or_cancel(
                                send_with_redirects_guarded(
                                    &worker_client,
                                    Method::GET,
                                    &stream_url,
                                    &hdrs_w,
                                    true,
                                    proxy_url.as_deref(),
                                    None,
                                    redirect_hop_guard.as_deref(),
                                ),
                                None,
                                &pause_tok,
                                &cancel_tok,
                                pause_notify.as_ref(),
                                cancel_notify.as_ref(),
                                Some(&abort_ev),
                            )
                            .await
                            {
                                StopOrTimeout::Ready(r) => r,
                                StopOrTimeout::Stopped | StopOrTimeout::TimedOut => break,
                            };

                            let rr_w = match send_w {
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
                                    sleep_interruptible_notify(
                                        Duration::from_millis(400 * attempt_w as u64),
                                        &pause_tok,
                                        &cancel_tok,
                                        pause_notify.as_ref(),
                                        cancel_notify.as_ref(),
                                        Some(&abort_ev),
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
                                        sleep_interruptible_notify(
                                            Duration::from_secs_f64(wait_s),
                                            &pause_tok,
                                            &cancel_tok,
                                            pause_notify.as_ref(),
                                            cancel_notify.as_ref(),
                                            Some(&abort_ev),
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
                                worker_errors.lock().push(NetError::Other(format!(
                                    "HTTP {st_w} on dynamic chunk {chunk_idx}"
                                )));
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                break;
                            }

                            // HTML gate detection MUST run before `st_w != 206`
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
                                worker_errors.lock().push(NetError::Other(format!(
                                    "HTTP {st_w} on dynamic chunk {chunk_idx}"
                                )));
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
                            let cr_ok = matches!(
                                parse_content_range(cr_w),
                                Some((s, _, tot))
                                    if s == pos && tot.map(|t| t == total_bytes).unwrap_or(true)
                            );
                            if !cr_ok {
                                worker_errors.lock().push(NetError::Other(format!(
                                    "Content-Range mismatch on dynamic chunk {chunk_idx}"
                                )));
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                                break;
                            }

                            wbuf.clear();
                            let mut last_f = Instant::now();
                            let mut cached_bv = coord.bisect_version();
                            let mut stream_w = rr_w.response.bytes_stream();
                            let mut s_err: Option<NetError> = None;

                            while !w_stop() {
                                let stall_timeout =
                                    dynamic_stall_timeout(coord.alive_worker_count());
                                let next_item = match wait_or_cancel(
                                    stream_w.next(),
                                    Some(stall_timeout),
                                    &pause_tok,
                                    &cancel_tok,
                                    pause_notify.as_ref(),
                                    cancel_notify.as_ref(),
                                    Some(&abort_ev),
                                )
                                .await
                                {
                                    StopOrTimeout::Ready(it) => it,
                                    StopOrTimeout::Stopped => break,
                                    StopOrTimeout::TimedOut => {
                                        s_err = Some(NetError::Other(format!(
                                            "Dynamic chunk {chunk_idx} stalled ({}s timeout)",
                                            stall_timeout.as_secs()
                                        )));
                                        break;
                                    }
                                };
                                let Some(item) = next_item else {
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
                                let thresh = limiter.effective_flush_bytes(
                                    pos.saturating_sub(c_start) + wbuf.len() as u64,
                                );
                                if wbuf.len() >= thresh
                                    || last_f.elapsed() >= Duration::from_millis(100)
                                    || pos + wbuf.len() as u64 > end
                                {
                                    match coord
                                        .flush_coalesced_buffer_async::<fn(u64, &[u8])>(
                                            &file,
                                            chunk_idx,
                                            pos,
                                            &mut wbuf,
                                            Some(&meter),
                                            None,
                                        )
                                        .await
                                    {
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
                                match coord
                                    .flush_coalesced_buffer_async::<fn(u64, &[u8])>(
                                        &file,
                                        chunk_idx,
                                        pos,
                                        &mut wbuf,
                                        Some(&meter),
                                        None,
                                    )
                                    .await
                                {
                                    Ok((np, _, _)) => pos = np,
                                    Err(e) => {
                                        merge_stream_flush_error(&mut s_err, e);
                                    }
                                }
                            }
                            if let Some(e) = s_err {
                                if e.to_string().contains("stalled")
                                    && coord.yield_chunk_to_peer(wid, chunk_idx, true)
                                {
                                    yielded = true;
                                    break;
                                }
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
                                worker_errors.lock().push(NetError::Other(format!(
                                    "Incomplete dynamic chunk {chunk_idx}"
                                )));
                                abort_ev.store(true, Ordering::Release);
                                coord.notify_all();
                            }
                            break;
                        }
                        if yielded || w_stop() {
                            break;
                        }
                        let (nxt, bisect_snap, bisect_done) = coord
                            .claim_next_chunk_async(
                                wid,
                                w_stop,
                                || {
                                    !probe_rejected.load(Ordering::Relaxed)
                                        && !abort_ev.load(Ordering::Relaxed)
                                },
                                true,
                            )
                            .await;
                        if let Some(snap) = bisect_snap {
                            state.lock().chunks = snap.clone();
                            if let Some(ref cb) = on_progress {
                                let mut lr = last_report.lock();
                                *lr = Instant::now();
                                drop(lr);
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
                        c_idx = nxt;
                    }
                    coord.release_worker(wid);
                })
            }
        };

        // Background tail Range probe (Connection 1) on its own independent HTTP/1.1 client
        let probe_handle = if can_probe {
            let file = file.clone();
            let coord = coord.clone();
            let state = state.clone();
            let host_caps = host_caps.clone();
            let multi_active = multi_active.clone();
            let probe_rejected = probe_rejected.clone();
            let probe_server_cap = probe_server_cap.clone();
            let conn0_done = conn0_done.clone();
            let probe_settled = probe_settled.clone();
            let probe_settled_flag = probe_settled_flag.clone();
            let abort_ev = abort_ev.clone();
            let meter = meter.clone();
            let worker_errors = worker_errors.clone();
            let spawned_workers = spawned_workers.clone();
            let spawn_range_worker = spawn_range_worker.clone();
            let stream_url = stream_url.clone();
            let stream_hdrs = stream_hdrs.clone();
            let stream_ua = stream_ua.clone();
            let route = opts.route.clone();
            let proxy_url = if is_loopback_url(&stream_url) {
                None
            } else {
                opts.route.proxy_url.clone()
            };
            let limiter = opts.limiter.clone();
            let pause_tok = opts.pause_token.clone();
            let cancel_tok = opts.cancel_token.clone();
            let pause_notify = opts.pause_notify.clone();
            let cancel_notify = opts.cancel_notify.clone();
            let host_key = opts.host_key.clone();
            let stream_dom = stream_dom.clone();
            let redirect_hop_guard = opts.redirect_hop_guard.clone();
            let expect_file = opts.expect_file;

            let tail_size = (total_bytes / max_chunks as u64).max(128 * 1024);
            let last_start = total_bytes.saturating_sub(tail_size);

            Some(tokio::spawn(async move {
                struct ProbeSettledGuard {
                    flag: Arc<AtomicBool>,
                    notify: Arc<Notify>,
                    fired: bool,
                }
                impl ProbeSettledGuard {
                    fn signal(&mut self) {
                        if !self.fired {
                            self.fired = true;
                            self.flag.store(true, Ordering::Release);
                            self.notify.notify_waiters();
                        }
                    }
                }
                impl Drop for ProbeSettledGuard {
                    fn drop(&mut self) {
                        self.signal();
                    }
                }
                let mut settled_guard = ProbeSettledGuard {
                    flag: probe_settled_flag,
                    notify: probe_settled,
                    fired: false,
                };
                let p_stop = || {
                    pause_tok.load(Ordering::Relaxed)
                        || cancel_tok.load(Ordering::Relaxed)
                        || abort_ev.load(Ordering::Relaxed)
                };
                if last_start < 65536 || p_stop() || conn0_done.load(Ordering::Acquire) {
                    settled_guard.signal();
                    return;
                }

                let Ok(probe_client) = make_worker_http1_client(
                    &stream_url,
                    &route,
                    conn_timeout,
                    stream_use_chrome,
                    stream_ua,
                ) else {
                    probe_rejected.store(true, Ordering::Release);
                    settled_guard.signal();
                    return;
                };

                let mut hdrs_p = stream_hdrs.clone();
                hdrs_p.insert(
                    "Range".into(),
                    format!("bytes={last_start}-{}", total_bytes - 1),
                );
                let send_p = match wait_or_cancel(
                    send_with_redirects_guarded(
                        &probe_client,
                        Method::GET,
                        &stream_url,
                        &hdrs_p,
                        true,
                        proxy_url.as_deref(),
                        None,
                        redirect_hop_guard.as_deref(),
                    ),
                    None,
                    &pause_tok,
                    &cancel_tok,
                    pause_notify.as_ref(),
                    cancel_notify.as_ref(),
                    Some(&abort_ev),
                )
                .await
                {
                    StopOrTimeout::Ready(r) => r,
                    StopOrTimeout::Stopped | StopOrTimeout::TimedOut => {
                        settled_guard.signal();
                        return;
                    }
                };

                let rr_p = match send_p {
                    Ok(r) => r,
                    Err(e)
                        if matches!(
                            e,
                            NetError::ProxyRequired(_) | NetError::PermanentHttp { .. }
                        ) =>
                    {
                        worker_errors.lock().push(e);
                        abort_ev.store(true, Ordering::Release);
                        coord.notify_all();
                        settled_guard.signal();
                        return;
                    }
                    Err(_) => {
                        probe_rejected.store(true, Ordering::Release);
                        settled_guard.signal();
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
                        && matches!(
                            parse_content_range(cr_p),
                            Some((s, _, tot))
                                if s == last_start && tot.map(|t| t == total_bytes).unwrap_or(true)
                        )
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
                    settled_guard.signal();
                    return;
                }

                // Preallocate asynchronously before atomically registering dynamic split!
                let pos0_now = coord.effective_cursor(0);
                if conn0_done.load(Ordering::Acquire)
                    || p_stop()
                    || pos0_now >= last_start.saturating_sub(65536)
                {
                    settled_guard.signal();
                    return;
                }
                if let Err(e) = fast_preallocate_async(&file, total_bytes, false).await {
                    if is_enospc(&e) {
                        worker_errors.lock().push(NetError::InsufficientDiskSpace(
                            "Insufficient disk space preallocating dynamic split".into(),
                        ));
                        abort_ev.store(true, Ordering::Release);
                    }
                    settled_guard.signal();
                    return;
                }

                if p_stop() {
                    settled_guard.signal();
                    return;
                }
                let Some(DynamicSplitPlan {
                    snapshot: snap,
                    middle_ids,
                    tail_id,
                }) = coord.try_register_dynamic_split(last_start, total_bytes, max_chunks, 65536)
                else {
                    settled_guard.signal();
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
                settled_guard.signal();

                // Launch middle workers
                for mid_id in middle_ids {
                    let h = spawn_range_worker(mid_id, Some(mid_id));
                    spawned_workers.lock().push(h);
                }

                // Stream the already-open tail 206 response directly into `tail_id`!
                let mut pos_p = last_start;
                let mut end_p = total_bytes - 1;
                let req_end_p = total_bytes - 1;
                let mut wbuf_p = Vec::with_capacity(HTTP_SLICE_MAX);
                let mut last_fp = Instant::now();
                let mut cached_bvp = coord.bisect_version();
                let mut stream_p = rr_p.response.bytes_stream();

                while !p_stop() {
                    let stall_timeout = dynamic_stall_timeout(coord.alive_worker_count());
                    let next_item = match wait_or_cancel(
                        stream_p.next(),
                        Some(stall_timeout),
                        &pause_tok,
                        &cancel_tok,
                        pause_notify.as_ref(),
                        cancel_notify.as_ref(),
                        Some(&abort_ev),
                    )
                    .await
                    {
                        StopOrTimeout::Ready(it) => it,
                        StopOrTimeout::Stopped | StopOrTimeout::TimedOut => break,
                    };
                    let Some(item) = next_item else {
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
                        match coord
                            .flush_coalesced_buffer_async::<fn(u64, &[u8])>(
                                &file,
                                tail_id,
                                pos_p,
                                &mut wbuf_p,
                                Some(&meter),
                                None,
                            )
                            .await
                        {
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
                    match coord
                        .flush_coalesced_buffer_async::<fn(u64, &[u8])>(
                            &file,
                            tail_id,
                            pos_p,
                            &mut wbuf_p,
                            Some(&meter),
                            None,
                        )
                        .await
                    {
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
        let mut next_encoded_disk_check: u64 = 8 * 1024 * 1024;
        let mut waited_probe = false;
        let mut wbuf0 = Vec::with_capacity(HTTP_SLICE_MAX);
        let mut decoded_scratch = Vec::new();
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
            let stall_timeout = dynamic_stall_timeout(coord.alive_worker_count());
            let next_item = match wait_or_cancel(
                stream0.next(),
                Some(stall_timeout),
                &opts.pause_token,
                &opts.cancel_token,
                opts.pause_notify.as_ref(),
                opts.cancel_notify.as_ref(),
                Some(&abort_ev),
            )
            .await
            {
                StopOrTimeout::Ready(it) => it,
                StopOrTimeout::Stopped => break,
                StopOrTimeout::TimedOut => {
                    conn0_err = Some(NetError::Other(format!(
                        "Stream-First connection stalled ({}s timeout)",
                        stall_timeout.as_secs()
                    )));
                    break;
                }
            };
            let Some(item) = next_item else {
                if is_encoded_stream
                    && let Err(e) = decompressor.finish(&mut wbuf0)
                {
                    conn0_err = Some(e);
                }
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
            let data_slice: &[u8] = if is_encoded_stream {
                decoded_scratch.clear();
                if let Err(e) = decompressor.push(&chunk, &mut decoded_scratch) {
                    conn0_err = Some(e);
                    break;
                }
                if decoded_scratch.is_empty() {
                    continue;
                }
                &decoded_scratch
            } else {
                &chunk
            };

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
            let take = (data_slice.len() as u64).min(rem) as usize;
            if take == 0 {
                break;
            }

            opts.limiter.consume_async(take as u64, worker_stop).await;
            if worker_stop() {
                break;
            }

            wbuf0.extend_from_slice(&data_slice[..take]);
            if is_encoded_stream && pos0.saturating_add(wbuf0.len() as u64) >= next_encoded_disk_check {
                next_encoded_disk_check = pos0
                    .saturating_add(wbuf0.len() as u64)
                    .saturating_add(8 * 1024 * 1024);
                if let Err(space_err) = ensure_disk_space(&opts.save_dir, 64 * 1024 * 1024, None) {
                    conn0_err = Some(NetError::InsufficientDiskSpace(space_err));
                    break;
                }
            }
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
                let flush_res = coord
                    .flush_coalesced_buffer_async(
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
                    )
                    .await;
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
                            let notified = probe_settled.notified();
                            tokio::pin!(notified);
                            notified.as_mut().enable();
                            if !probe_settled_flag.load(Ordering::Acquire) {
                                let _ = wait_or_cancel(
                                    notified,
                                    Some(Duration::from_millis(60)),
                                    &opts.pause_token,
                                    &opts.cancel_token,
                                    opts.pause_notify.as_ref(),
                                    opts.cancel_notify.as_ref(),
                                    Some(&abort_ev),
                                )
                                .await;
                            }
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
            match coord
                .flush_coalesced_buffer_async::<fn(u64, &[u8])>(
                    &file,
                    0,
                    pos0,
                    &mut wbuf0,
                    Some(&meter),
                    None,
                )
                .await
            {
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
                supports_range: !is_encoded_stream && (ar_low.contains("bytes") || status == 206),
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
