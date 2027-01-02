// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

//! Mode C: Single-stream HTTP downloader with Range resume, HTTP 416 handling, transparent
//! `Content-Encoding` decompression, `Content-Disposition` rename at byte 0, HTML/anti-bot
//! challenge detection, instant pause/cancel wake, async offloaded disk I/O, and live head/tail
//! archive encryption inspection.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aether_core::fs_io::{
    ensure_disk_space, fast_preallocate_async, reserve_unique_target_filename, safe_unlink_async,
    win_long_fs_path,
};
use aether_core::quotas::parse_retry_after_header;
use aether_core::security::is_loopback_url;
use futures::StreamExt;
use http::Method;
use parking_lot::Mutex;

use crate::client::{
    ManagedCookieJar, StreamDecompressor, is_chrome_tls_host, map_wreq_error,
    parse_content_disposition, parse_content_encoding_chain, parse_content_range,
    parse_content_range_total, parse_strong_etag, same_normalized_origin,
    send_with_redirects_guarded,
};
use crate::limiter::SpeedMeter;
use crate::{HTTP_SLICE_MAX, MAX_CHUNK_RETRIES, NetError, NetResult};

use super::{
    HttpDownloadOptions, ProgressUpdate, SOLO_STALL_TIMEOUT, SequentialWritePipeline,
    SharedTransferState, StopOrTimeout, build_request_headers, check_archive_encryption_and_notify,
    check_file_tail_encryption_async, extract_user_agent, fire_verdict,
    http_last_modified_mismatch, make_pooled_client_for_url, read_html_snippet,
    sleep_interruptible_notify, validate_refreshed_http_url, wait_for_stop_signal, wait_or_cancel,
};

const MAX_CAPPED_RANGE_SLICES: u32 = 4096;

pub(super) fn compute_single_stream_range_len(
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

pub(super) fn compute_single_stream_expected_total(
    status: u16,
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
        // RFC 9110 §14.4: HTTP 206 with `Content-Range: bytes start-end/*` explicitly declares an
        // unknown complete-length; never treat the single slice length as the complete file total.
        if status == 206 && cr_total_opt.is_none() {
            return Ok(0);
        }
        Ok(cr_total_opt
            .filter(|&t| t > 0)
            .map_or(sum, |cr_tot| cr_tot.max(sum)))
    } else if let Some(cr_tot) = cr_total_opt.filter(|&t| t > 0) {
        Ok(cr_tot)
    } else if append_mode {
        match cr_range_len {
            Some(rl) => {
                let sum = written_start.checked_add(rl).ok_or_else(|| {
                    NetError::Other("Invalid Content-Range/Content-Length overflow".into())
                })?;
                if status == 206 { Ok(0) } else { Ok(sum) }
            }
            None => Ok(0),
        }
    } else if status == 206 {
        Ok(0)
    } else if stream_len > 0 {
        Ok(stream_len)
    } else {
        Ok(cr_range_len.unwrap_or(0))
    }
}

pub(super) async fn run_single_stream_http(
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
    let mut client = make_pooled_client_for_url(
        &url,
        &opts.route,
        conn_timeout,
        use_chrome,
        4,
        extract_user_agent(&extra_headers),
    )?;
    let should_stop =
        || opts.pause_token.load(Ordering::Relaxed) || opts.cancel_token.load(Ordering::Relaxed);

    let mut attempt = 0u32;
    let mut progress_retry_resets = 0u32;
    let mut capped_range_slices = 0u32;
    let mut unknown_total_206_active = false;
    let mut burst_429 = 0u32;
    let mut url_refreshed = false;
    let mut force_no_range = false;
    let mut caller_no_range = !supports_range && win_long_fs_path(&part_path).exists();
    let mut range_resets = 0u32;
    let mut cd_applied = false;
    // Carry ManagedCookieJar across capped HTTP 206 slices so session/auth cookies persist
    let mut cookie_jar = ManagedCookieJar::new();
    // Allocate reusable double buffers ONCE across all single-stream retries/slices
    let mut wbuf = Vec::with_capacity(HTTP_SLICE_MAX);
    let mut spare_buf = Vec::with_capacity(HTTP_SLICE_MAX);
    let mut decoded_scratch = Vec::new();

    loop {
        if opts.cancel_token.load(Ordering::Relaxed) {
            return Err(NetError::Cancelled);
        }
        if opts.pause_token.load(Ordering::Relaxed) {
            return Err(NetError::Paused);
        }

        let (
            known_total,
            known_downloaded,
            known_etag,
            known_last_modified,
            if_range_val,
            has_chunks_meta,
        ) = {
            let st = state.lock();
            if st.supports_range && !caller_no_range {
                supports_range = true;
            }
            let ir = if !st.etag.is_empty() {
                st.etag.clone()
            } else {
                st.last_modified.clone()
            };
            (
                st.total_bytes,
                st.downloaded_bytes,
                st.etag.clone(),
                st.last_modified.clone(),
                ir,
                !st.chunks.is_empty(),
            )
        };

        let mut existing =
            if force_no_range || caller_no_range || !supports_range || has_chunks_meta {
                0
            } else {
                fs::metadata(win_long_fs_path(&part_path))
                    .map(|m| m.len())
                    .unwrap_or(0)
            };
        if known_total > 0 && existing == known_total && !has_chunks_meta {
            if known_downloaded >= known_total {
                fire_verdict(state, &opts.on_preintercept, true, "ok");
                return Ok(());
            }
            // Full-length `.aetherpart` without chunk metadata and with `downloaded_bytes < total`
            // (e.g. crash right after multi-chunk preallocation before saving chunks): never
            // promote unverified/zero-filled bytes as complete — unlink and redownload cleanly.
            let _ = safe_unlink_async(&part_path).await;
            existing = 0;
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

        let send_res = match wait_or_cancel(
            send_with_redirects_guarded(
                &client,
                Method::GET,
                &url,
                &req_hdrs,
                true,
                proxy_url.as_deref(),
                Some(cookie_jar.clone()),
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
                    Duration::from_secs(attempt as u64),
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
                if safe_unlink_async(&part_path).await.is_err() {
                    force_no_range = true;
                }
                {
                    let mut st = state.lock();
                    st.downloaded_bytes = 0;
                    st.total_bytes = tot416;
                    st.chunks.clear();
                    st.etag.clear();
                    st.last_modified.clear();
                    super::emit_http_metadata(opts, &st);
                }
                if let Some(ref cb) = opts.on_progress {
                    cb(ProgressUpdate {
                        downloaded_bytes: 0,
                        total_bytes: tot416,
                        speed_bps: 0.0,
                        eta_seconds: 0,
                        chunks: Vec::new(),
                    });
                }
                continue;
            }
        }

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
            if let Some((nu, nh)) = refreshed {
                validate_refreshed_http_url(&opts.orig_url, &url, &nu)?;
                if let Some(ref guard) = opts.redirect_hop_guard {
                    guard(&nu).map_err(NetError::ProxyRequired)?;
                }
                let prev_url = std::mem::replace(&mut url, nu);
                if prev_url != url {
                    let mut st = state.lock();
                    st.etag.clear();
                    st.last_modified.clear();
                    st.final_url = url.clone();
                    super::emit_http_metadata(opts, &st);
                    if !same_normalized_origin(&prev_url, &url) {
                        cookie_jar = ManagedCookieJar::new();
                    }
                }
                if is_loopback_url(&prev_url) != is_loopback_url(&url) {
                    let use_chrome_next = opts.prefer_chrome_tls
                        || is_chrome_tls_host(&url)
                        || is_chrome_tls_host(&opts.orig_url);
                    client = make_pooled_client_for_url(
                        &url,
                        &opts.route,
                        conn_timeout,
                        use_chrome_next,
                        4,
                        extract_user_agent(&nh),
                    )?;
                }
                extra_headers = nh;
                url_refreshed = true;
                continue;
            }
        }

        if status == 416 && existing > 0 && unknown_total_206_active {
            // End-of-file for an unknown-length `206 Content-Range: bytes .../*` sequence:
            // RFC 9110 §15.5.17 signals no remaining bytes at `Range: bytes=<existing>-`.
            let cr_tot_416 = rr
                .response
                .headers()
                .get(http::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range)
                .and_then(|(_, _, tot)| tot);
            if cr_tot_416.is_none_or(|t| t == existing) {
                {
                    let mut st = state.lock();
                    st.downloaded_bytes = existing;
                    st.total_bytes = existing;
                }
                if let Some(ref cb) = opts.on_progress {
                    cb(ProgressUpdate {
                        downloaded_bytes: existing,
                        total_bytes: existing,
                        speed_bps: 0.0,
                        eta_seconds: 0,
                        chunks: Vec::new(),
                    });
                }
                return Ok(());
            }
        }

        if existing > 0
            && req_hdrs.contains_key("Range")
            && !force_no_range
            && !should_stop()
            && (matches!(status, 403 | 416) || (status == 503 && attempt >= 2))
        {
            unknown_total_206_active = false;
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
            sleep_interruptible_notify(
                Duration::from_secs(attempt as u64),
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
                if safe_unlink_async(&part_path).await.is_err() {
                    force_no_range = true;
                }
                {
                    let mut st = state.lock();
                    st.downloaded_bytes = 0;
                    st.total_bytes = cr_mismatch_total;
                    st.chunks.clear();
                    st.etag.clear();
                    st.last_modified.clear();
                    super::emit_http_metadata(opts, &st);
                }
                if let Some(ref cb) = opts.on_progress {
                    cb(ProgressUpdate {
                        downloaded_bytes: 0,
                        total_bytes: cr_mismatch_total,
                        speed_bps: 0.0,
                        eta_seconds: 0,
                        chunks: Vec::new(),
                    });
                }
                continue;
            }
        }

        let resp_etag_early = hdrs
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_strong_etag)
            .unwrap_or_default();
        let resp_lm_early = hdrs
            .get(http::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        // Strong ETag or Last-Modified mismatch on resumed 206: never splice mismatched file versions!
        let etag_mismatch = append_mode
            && !known_etag.is_empty()
            && !resp_etag_early.is_empty()
            && known_etag != resp_etag_early;
        let lm_mismatch = append_mode
            && (known_etag.is_empty() || resp_etag_early.is_empty())
            && !known_last_modified.is_empty()
            && !resp_lm_early.is_empty()
            && http_last_modified_mismatch(&known_last_modified, &resp_lm_early);
        if etag_mismatch || lm_mismatch {
            range_resets += 1;
            if range_resets > 3 {
                return Err(NetError::Other(if etag_mismatch {
                    "Server repeatedly returned mismatched ETag on resumed HTTP 206".into()
                } else {
                    "Server repeatedly returned mismatched Last-Modified on resumed HTTP 206".into()
                }));
            }
            if safe_unlink_async(&part_path).await.is_err() {
                force_no_range = true;
            }
            let reset_tot = cr_total_opt.unwrap_or(0);
            {
                let mut st = state.lock();
                st.downloaded_bytes = 0;
                st.total_bytes = reset_tot;
                st.chunks.clear();
                st.etag = resp_etag_early;
                st.last_modified = resp_lm_early;
                super::emit_http_metadata(opts, &st);
            }
            if let Some(ref cb) = opts.on_progress {
                cb(ProgressUpdate {
                    downloaded_bytes: 0,
                    total_bytes: reset_tot,
                    speed_bps: 0.0,
                    eta_seconds: 0,
                    chunks: Vec::new(),
                });
            }
            continue;
        }

        let resp_enc_chain = parse_content_encoding_chain(hdrs)?;
        let written_start = if append_mode { existing } else { 0 };
        if append_mode && written_start > 0 && !resp_enc_chain.is_empty() {
            // Cannot feed a mid-stream byte offset into a fresh StreamDecompressor:
            // treat as non-resumable and restart cleanly from byte 0!
            range_resets += 1;
            if range_resets > 3 {
                return Err(NetError::Other(
                    "Server repeatedly returned encoded Content-Encoding on resumed Range request"
                        .into(),
                ));
            }
            let _ = safe_unlink_async(&part_path).await;
            force_no_range = true;
            supports_range = false;
            {
                let mut st = state.lock();
                st.downloaded_bytes = 0;
                st.total_bytes = 0;
                st.chunks.clear();
                st.supports_range = false;
                st.etag.clear();
                st.last_modified.clear();
                super::emit_http_metadata(opts, &st);
            }
            if let Some(ref cb) = opts.on_progress {
                cb(ProgressUpdate {
                    downloaded_bytes: 0,
                    total_bytes: 0,
                    speed_bps: 0.0,
                    eta_seconds: 0,
                    chunks: Vec::new(),
                });
            }
            continue;
        }
        let mut decompressor = StreamDecompressor::from_chain(&resp_enc_chain)?;
        let is_encoded_stream = decompressor.is_active();
        let stream_len = if is_encoded_stream {
            0
        } else {
            hdrs.get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };
        let expected_total = if is_encoded_stream {
            0
        } else {
            compute_single_stream_expected_total(
                status,
                append_mode,
                written_start,
                stream_len,
                cr_total_opt,
                cr_range_len,
            )?
        };
        if status == 206 && cr_total_opt.is_none() && !is_encoded_stream {
            unknown_total_206_active = true;
        } else if expected_total > 0 {
            unknown_total_206_active = false;
        }

        fire_verdict(state, &opts.on_preintercept, true, "ok");

        // Unlink stale .aetherpart BEFORE updating validators, renaming, or checking disk space!
        let had_stale = !append_mode && win_long_fs_path(&part_path).exists();
        if had_stale {
            safe_unlink_async(&part_path)
                .await
                .map_err(|e| NetError::Other(format!("Failed to unlink stale part: {e}")))?;
        }
        if !append_mode && !win_long_fs_path(&part_path).exists() {
            caller_no_range = false;
            force_no_range = false;
        }

        let resp_etag = resp_etag_early;
        let resp_lm = resp_lm_early;
        let ar_ok = !is_encoded_stream
            && (hdrs
                .get(http::header::ACCEPT_RANGES)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_ascii_lowercase().contains("bytes"))
                .unwrap_or(false)
                || status == 206);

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
        if !append_mode
            && !raw_cdisp.is_empty()
            && !cd_applied
            && let Some(cd_name) = parse_content_disposition(&raw_cdisp)
        {
            cd_applied = true;
            let mut st = state.lock();
            if st.filename != cd_name {
                let (uniq, guard) = reserve_unique_target_filename(&opts.save_dir, &cd_name);
                let new_part = aether_core::fs_io::part_path(&opts.save_dir.join(&uniq));
                st.filename = uniq;
                st.part_path = new_part.clone();
                st.target_slot_guard = Some(guard);
                part_path = new_part;
            }
        }
        super::emit_http_metadata(opts, &state.lock());

        if expected_total > 0 {
            ensure_disk_space(
                &opts.save_dir,
                expected_total,
                if append_mode { Some(&part_path) } else { None },
            )
            .map_err(NetError::InsufficientDiskSpace)?;
        } else if is_encoded_stream {
            ensure_disk_space(&opts.save_dir, 16 * 1024 * 1024, None)
                .map_err(NetError::InsufficientDiskSpace)?;
        }

        let mut open_opts = OpenOptions::new();
        open_opts.create(true).write(true);
        if append_mode {
            open_opts.append(true);
        } else {
            open_opts.truncate(true);
        }
        let fp = open_opts
            .open(win_long_fs_path(&part_path))
            .map_err(|e| NetError::Other(format!("Failed to open part file: {e}")))?;
        if !append_mode && expected_total > 0 {
            let _ = fast_preallocate_async(&fp, expected_total, true).await;
        }
        let mut writer = SequentialWritePipeline::new(fp, std::mem::take(&mut spare_buf));

        let mut written = written_start;
        let mut next_encoded_disk_check: u64 = 8 * 1024 * 1024;
        let mut meter = SpeedMeter::new();
        wbuf.clear();
        let mut head_buf = Vec::new();
        let mut enc_checked = written_start > 0;
        let mut last_flush = Instant::now();
        let mut last_ui = Instant::now();
        cookie_jar = rr.resolved_cookie_jar;
        let mut stream = rr.response.bytes_stream();
        let mut stream_err: Option<NetError> = None;

        // Hoist stop_fut and reusable stall timer OUTSIDE the per-packet streaming loop!
        let stop_fut = wait_for_stop_signal(
            &opts.pause_token,
            &opts.cancel_token,
            opts.pause_notify.as_ref(),
            opts.cancel_notify.as_ref(),
            None,
        );
        tokio::pin!(stop_fut);
        let mut last_data_at = tokio::time::Instant::now();
        let mut armed_deadline = last_data_at + SOLO_STALL_TIMEOUT;
        let stall_sleep = tokio::time::sleep_until(armed_deadline);
        tokio::pin!(stall_sleep);

        while !should_stop() {
            let next_item = loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_fut => break None,
                    item = stream.next() => {
                        let now_t = tokio::time::Instant::now();
                        last_data_at = now_t;
                        let next_dl = now_t + SOLO_STALL_TIMEOUT;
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
                        let actual_dl = last_data_at + SOLO_STALL_TIMEOUT;
                        if now_t >= actual_dl {
                            stream_err = Some(NetError::Stalled(format!(
                                "HTTP stream stalled ({}s timeout)",
                                SOLO_STALL_TIMEOUT.as_secs()
                            )));
                            break None;
                        }
                        armed_deadline = actual_dl;
                        stall_sleep.as_mut().reset(armed_deadline);
                    }
                }
            };
            let Some(Some(item)) = next_item else {
                if stream_err.is_none() && !should_stop() && is_encoded_stream {
                    decoded_scratch.clear();
                    if let Err(e) = decompressor.finish(&mut decoded_scratch) {
                        stream_err = Some(e);
                    } else if !decoded_scratch.is_empty() {
                        wbuf.extend_from_slice(&decoded_scratch);
                    }
                }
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
            let data_slice: &[u8] = if is_encoded_stream {
                decoded_scratch.clear();
                if let Err(e) = decompressor.push(&chunk, &mut decoded_scratch) {
                    stream_err = Some(e);
                    break;
                }
                if decoded_scratch.is_empty() {
                    continue;
                }
                &decoded_scratch
            } else {
                &chunk
            };

            if opts.limiter.is_throttled() {
                opts.limiter
                    .consume_async(data_slice.len() as u64, should_stop)
                    .await;
                last_data_at = tokio::time::Instant::now();
                let next_dl = last_data_at + SOLO_STALL_TIMEOUT;
                if next_dl.saturating_duration_since(armed_deadline) >= Duration::from_millis(250) {
                    armed_deadline = next_dl;
                    stall_sleep.as_mut().reset(armed_deadline);
                }
                if should_stop() {
                    break;
                }
            }
            if !enc_checked && head_buf.len() < 8192 {
                let need = 8192usize.saturating_sub(head_buf.len());
                head_buf.extend_from_slice(&data_slice[..data_slice.len().min(need)]);
                if head_buf.len() >= 64 {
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
            }
            wbuf.extend_from_slice(data_slice);
            meter.record(data_slice.len() as u64);

            let live_written = written
                .saturating_add(writer.pending_bytes())
                .saturating_add(wbuf.len() as u64);
            let thresh = opts.limiter.effective_flush_bytes(live_written);
            let flush_interval = if opts.limiter.is_throttled() {
                Duration::from_millis(100)
            } else {
                Duration::from_millis(250)
            };
            if wbuf.len() >= thresh || last_flush.elapsed() >= flush_interval {
                let committed = match writer.submit_and_drain(&mut wbuf).await {
                    Ok(c) => c,
                    Err(e) => {
                        state.lock().downloaded_bytes = written;
                        return Err(e);
                    }
                };
                written = written.saturating_add(committed);
                last_flush = Instant::now();
                if is_encoded_stream
                    && written.saturating_add(writer.pending_bytes()) >= next_encoded_disk_check
                {
                    next_encoded_disk_check = written
                        .saturating_add(writer.pending_bytes())
                        .saturating_add(8 * 1024 * 1024);
                    let dir_for_check = opts.save_dir.clone();
                    match tokio::task::spawn_blocking(move || {
                        ensure_disk_space(&dir_for_check, 64 * 1024 * 1024, None)
                    })
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(space_err)) => {
                            stream_err = Some(NetError::InsufficientDiskSpace(space_err));
                            break;
                        }
                        Err(e) => {
                            stream_err =
                                Some(NetError::Other(format!("Disk space check join error: {e}")));
                            break;
                        }
                    }
                }
            }
            if last_ui.elapsed() >= Duration::from_millis(100) {
                last_ui = Instant::now();
                let ui_bytes = written
                    .saturating_add(writer.pending_bytes())
                    .saturating_add(wbuf.len() as u64);
                let bps = meter.sample();
                let eta = if expected_total > ui_bytes && bps > 1.0 {
                    ((expected_total - ui_bytes) as f64 / bps) as u64
                } else {
                    0
                };
                if let Some(ref cb) = opts.on_progress {
                    cb(ProgressUpdate {
                        downloaded_bytes: ui_bytes,
                        total_bytes: expected_total,
                        speed_bps: bps,
                        eta_seconds: eta,
                        chunks: Vec::new(),
                    });
                }
            }
        }

        let discard_wbuf = matches!(
            stream_err,
            Some(NetError::InsufficientDiskSpace(_) | NetError::DecompressionBomb(_))
        );
        if discard_wbuf {
            wbuf.clear();
        } else if !enc_checked && !wbuf.is_empty() && head_buf.len() < 8192 {
            let need = 8192usize.saturating_sub(head_buf.len());
            head_buf.extend_from_slice(&wbuf[..wbuf.len().min(need)]);
        }
        let tail_committed = match writer.flush_all(&mut wbuf).await {
            Ok(n) => n,
            Err(flush_err) => {
                if discard_wbuf {
                    0
                } else {
                    return Err(flush_err);
                }
            }
        };
        written = written.saturating_add(tail_committed);
        if let Some(ref cb) = opts.on_progress {
            let bps = meter.sample();
            let eta = if expected_total > written && bps > 1.0 {
                ((expected_total - written) as f64 / bps) as u64
            } else {
                0
            };
            cb(ProgressUpdate {
                downloaded_bytes: written,
                total_bytes: expected_total,
                speed_bps: bps,
                eta_seconds: eta,
                chunks: Vec::new(),
            });
        }
        spare_buf = writer.into_spare_buf();
        if !enc_checked && head_buf.len() >= 64 {
            let _ = check_archive_encryption_and_notify(
                state,
                &opts.on_encryption_detected,
                &head_buf,
                &[],
                expected_total,
            );
        }

        // Final tail encryption check once transfer finishes (offloaded to spawn_blocking)
        if !should_stop()
            && written >= 64
            && let Ok(rf) = File::open(win_long_fs_path(&part_path))
        {
            check_file_tail_encryption_async(
                Arc::new(rf),
                written,
                state,
                &opts.on_encryption_detected,
            )
            .await;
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
            if written > written_start && progress_retry_resets < 64 {
                attempt = 0;
                progress_retry_resets += 1;
            }
            attempt += 1;
            if attempt > MAX_CHUNK_RETRIES {
                return Err(e);
            }
            sleep_interruptible_notify(
                Duration::from_secs(attempt as u64),
                &opts.pause_token,
                &opts.cancel_token,
                opts.pause_notify.as_ref(),
                opts.cancel_notify.as_ref(),
                None,
            )
            .await;
            continue;
        }
        if should_stop() {
            return Ok(());
        }
        if status == 206 && cr_total_opt.is_none() && !is_encoded_stream {
            if written > written_start {
                capped_range_slices += 1;
                if capped_range_slices > MAX_CAPPED_RANGE_SLICES {
                    return Err(NetError::Other(format!(
                        "Exceeded maximum capped HTTP 206 range slices ({MAX_CAPPED_RANGE_SLICES}) at {written} bytes"
                    )));
                }
                attempt = 0;
                continue;
            }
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
            sleep_interruptible_notify(
                Duration::from_secs(attempt as u64),
                &opts.pause_token,
                &opts.cancel_token,
                opts.pause_notify.as_ref(),
                opts.cancel_notify.as_ref(),
                None,
            )
            .await;
            continue;
        }
        return Ok(());
    }
}
