// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;
use aether_core::fs_io::compute_file_sha256;
use aether_core::security::is_loopback_url;
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicUsize;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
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
                let method = req_line
                    .split_whitespace()
                    .next()
                    .unwrap_or("GET")
                    .to_string();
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

                if cfg.support_range
                    && !if_range_mismatch
                    && let Some(range_val) = headers.get("range")
                {
                    range_c.fetch_add(1, Ordering::SeqCst);
                    if let Some(spec) = range_val.strip_prefix("bytes=") {
                        let (s_str, e_str) = spec.split_once('-').unwrap_or((spec, ""));
                        let start: usize = s_str.parse().unwrap_or(0);
                        let end: usize = if e_str.is_empty() {
                            total.saturating_sub(1)
                        } else {
                            e_str
                                .parse::<usize>()
                                .unwrap_or(total.saturating_sub(1))
                                .min(total.saturating_sub(1))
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
                                    tokio::time::sleep(Duration::from_millis(cfg.delay_chunk0_ms))
                                        .await;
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

    (
        format!("http://127.0.0.1:{port}/file.bin"),
        total_reqs,
        range_reqs,
    )
}

fn make_payload(size: usize) -> (Vec<u8>, String) {
    let data: Vec<u8> = (0..size)
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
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
    assert!(
        verdict_ok.load(Ordering::SeqCst),
        "pre-intercept verdict must fire true"
    );
    assert!(
        out.used_stream_first_split,
        "Stream-First should have split mid-stream"
    );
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
    opts.saved_downloaded_bytes = 8;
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
    assert_eq!(
        caps.get_cap(&["127.0.0.1"]),
        None,
        "416 must not lower host cap"
    );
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
    assert!(
        compute_single_stream_range_len(0, Some(u64::MAX))
            .unwrap_err()
            .to_string()
            .contains("Invalid Content-Range/Content-Length overflow")
    );
    assert!(
        compute_single_stream_expected_total(206, true, 10, u64::MAX - 5, None, None)
            .unwrap_err()
            .to_string()
            .contains("Invalid Content-Range/Content-Length overflow")
    );
    assert!(
        compute_single_stream_expected_total(206, true, 10, 0, None, Some(u64::MAX - 5))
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
                // Wait for client close (bounded) instead of sleeping unconditionally
                let mut drain = [0u8; 16];
                let _ = tokio::time::timeout(Duration::from_millis(200), sock.read(&mut drain))
                    .await;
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
        compute_single_stream_expected_total(206, true, 100, 100, Some(500), Some(100)).unwrap(),
        500
    );
    assert_eq!(
        compute_single_stream_expected_total(206, true, 100, 100, None, Some(100)).unwrap(),
        0
    );
    assert_eq!(
        compute_single_stream_expected_total(206, true, 100, 400, Some(500), Some(400)).unwrap(),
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
        assert!(
            !dir.path()
                .join(format!("bad206_{idx}.bin.aetherpart"))
                .exists()
        );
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
        0
    );
    assert_eq!(
        resolve_stream_first_total_bytes(200, 1000, None).unwrap(),
        1000
    );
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
    for (idx, cr_hdr) in [Some("Content-Range: bytes 100-1099/5000\r\n"), None]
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
        assert!(
            !dir.path()
                .join(format!("bad_modeb_{idx}.bin.aetherpart"))
                .exists()
        );
    }
}

#[tokio::test]
async fn mode_b_and_mode_c_reject_non_200_206_statuses_and_preserve_part_file() {
    for (status_code, status_line) in [
        (
            204u16,
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        ),
        (
            302u16,
            "HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
        (
            304u16,
            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
        ),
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
        assert!(
            !dir_b
                .path()
                .join(format!("modeb_{status_code}.bin"))
                .exists()
        );
        assert!(
            !dir_b
                .path()
                .join(format!("modeb_{status_code}.bin.aetherpart"))
                .exists()
        );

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
    assert_eq!(same_hdrs.get("Cookie").map(String::as_str), Some("fresh=2"));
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
    assert!(
        !same_no_cookie
            .keys()
            .any(|k| k.eq_ignore_ascii_case("cookie"))
    );

    // Cross-origin or unparseable URL: strips Authorization, Proxy-Authorization, Sec-Fetch-Site, Cookie
    for (u0, u1) in [
        ("http://127.0.0.1:8001/a", "http://127.0.0.1:8002/b"),
        ("https://origin.example/a", "http://origin.example/a"),
        ("not a url", "not a url"),
    ] {
        let cross = build_post_redirect_headers(u0, u1, &raw_extra, "");
        assert!(
            !cross
                .keys()
                .any(|k| k.eq_ignore_ascii_case("authorization"))
        );
        assert!(
            !cross
                .keys()
                .any(|k| k.eq_ignore_ascii_case("proxy-authorization"))
        );
        assert!(
            !cross
                .keys()
                .any(|k| k.eq_ignore_ascii_case("sec-fetch-site"))
        );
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
                        let end: usize = e_str.parse().unwrap_or(total - 1).min(total - 1);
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
    sensitive_headers.insert(
        "Proxy-Authorization".into(),
        "Basic cHJveHk6c2VjcmV0".into(),
    );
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
    assert_eq!(
        compute_file_sha256(&out_split.final_path).unwrap(),
        split_sha
    );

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
async fn mode_a_resume_html_gate_runs_before_200_206_downshift_and_preserves_part_and_host_caps() {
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
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET",
                )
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

        let mut opts =
            HttpDownloadOptions::simple(target_url.clone(), nested_save.clone(), "secret.bin");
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
        assert_eq!(
            recorded.len(),
            1,
            "expected exactly 1 verdict for {target_url}"
        );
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
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET",
                )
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
    assert!(
        validate_refreshed_http_url(
            "http://127.0.0.1:8080/a",
            "http://127.0.0.1:8080/a",
            "http://127.0.0.1:8080/b",
        )
        .is_ok()
    );
    assert!(
        validate_refreshed_http_url(
            "http://127.0.0.1:8080/a",
            "https://cdn.example.com/b",
            "https://cdn2.example.com/c",
        )
        .is_ok()
    );
}

#[tokio::test]
async fn download_http_redirect_hop_guard_blocks_initial_url_redirects_and_refresh_across_modes() {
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
        assert!(
            !recorded[0].0,
            "verdict must be negative on guarded initial URL"
        );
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
                let path = req_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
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

        let out = download_http(opts).await.unwrap_or_else(|e| {
            panic!("{mode_name}: expected proxied refresh to succeed, got: {e:?}")
        });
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
                .write_all(b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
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
                let path = req_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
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
        let out = download_http(opts).await.expect(
            "Mode B dynamic 410 with refresh callback should hand off to Mode A and recover",
        );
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
                    tokio::time::sleep(Duration::from_millis(40)).await;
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

#[tokio::test]
async fn gzip_encoded_file_and_cloudflare_challenge_are_transparently_decompressed() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    let plain_payload: Vec<u8> = (0..180_000usize)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xFF) as u8)
        .collect();
    let expected_sha = hex::encode(Sha256::digest(&plain_payload));

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&plain_payload).unwrap();
    let gz_payload = Arc::new(gz.finish().unwrap());

    let cf_html = "<!doctype html><html><head><title>Just a moment...</title></head><body><div class=\"cf-turnstile\">Verify</div></body></html>";
    let mut gz_cf = GzEncoder::new(Vec::new(), Compression::default());
    gz_cf.write_all(cf_html.as_bytes()).unwrap();
    let gz_cf_bytes = Arc::new(gz_cf.finish().unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let saw_identity_ae = Arc::new(AtomicBool::new(false));
    let saw_ae_srv = Arc::clone(&saw_identity_ae);
    let gz_srv = Arc::clone(&gz_payload);
    let cf_srv = Arc::clone(&gz_cf_bytes);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let gz_srv = Arc::clone(&gz_srv);
            let cf_srv = Arc::clone(&cf_srv);
            let saw_ae_srv = Arc::clone(&saw_ae_srv);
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
                    let low = line.to_ascii_lowercase();
                    if low.starts_with("accept-encoding:") && low.contains("identity") {
                        saw_ae_srv.store(true, Ordering::SeqCst);
                    }
                }
                drop(reader);

                if path == "/gzip_file.bin" {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        gz_srv.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&gz_srv).await;
                } else if path == "/xgzip_file.bin" {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: x-gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        gz_srv.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&gz_srv).await;
                } else if path == "/cf_gzip" {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        cf_srv.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&cf_srv).await;
                }
            });
        }
    });

    // 1. Server ignores Accept-Encoding: identity and returns Content-Encoding: gzip -> decompressed bytes on disk!
    let dir = tempdir().unwrap();
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/gzip_file.bin"),
        dir.path().to_path_buf(),
        "gzip_file.bin",
    );
    opts.desired_chunks = 1;
    let out = download_http(opts).await.unwrap();
    assert!(
        saw_identity_ae.load(Ordering::SeqCst),
        "client must still send Accept-Encoding: identity on the wire"
    );
    assert_eq!(out.downloaded_bytes, plain_payload.len() as u64);
    assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);

    // 2. Server returns Content-Encoding: x-gzip (handled by our residual StreamDecompressor!)
    let mut opts2 = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/xgzip_file.bin"),
        dir.path().to_path_buf(),
        "xgzip_file.bin",
    );
    opts2.desired_chunks = 1;
    let out2 = download_http(opts2).await.unwrap();
    assert_eq!(out2.downloaded_bytes, plain_payload.len() as u64);
    assert_eq!(compute_file_sha256(&out2.final_path).unwrap(), expected_sha);

    // 3. Gzip-encoded Cloudflare challenge HTML -> detected as HtmlResponse with challenge_detected!
    let mut opts3 = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/cf_gzip"),
        dir.path().to_path_buf(),
        "cf_target.zip",
    );
    opts3.desired_chunks = 1;
    let err = download_http(opts3).await.unwrap_err();
    match err {
        NetError::HtmlResponse {
            challenge_detected: Some(msg),
            ..
        } => {
            assert!(
                msg.to_ascii_lowercase().contains("captcha")
                    || msg.to_ascii_lowercase().contains("cloudflare"),
                "unexpected challenge message: {msg}"
            );
        }
        other => panic!("expected HtmlResponse with challenge_detected, got: {other:?}"),
    }
}

#[tokio::test]
async fn pause_and_cancel_notify_wake_immediately_on_hung_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let req_seen = Arc::new(Notify::new());
    let req_seen_srv = Arc::clone(&req_seen);

    // Server accepts TCP connection and hangs forever without replying
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            req_seen_srv.notify_waiters();
            held.push(sock);
        }
    });

    // 1. Instant pause_notify wakeup (< 1s instead of 30s timeout!)
    let dir = tempdir().unwrap();
    let pause_notify = Arc::new(Notify::new());
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/hung_pause.bin"),
        dir.path().to_path_buf(),
        "hung_pause.bin",
    );
    opts.desired_chunks = 1;
    opts.pause_notify = Some(Arc::clone(&pause_notify));
    let pause_tok = opts.pause_token.clone();
    let seen_bg = Arc::clone(&req_seen);
    let pn_bg = Arc::clone(&pause_notify);

    let start = Instant::now();
    tokio::spawn(async move {
        seen_bg.notified().await;
        pause_tok.store(true, Ordering::Release);
        pn_bg.notify_waiters();
    });

    let err = download_http(opts).await.unwrap_err();
    assert!(matches!(err, NetError::Paused));
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "pause_notify must wake immediately without waiting for 30s timeout, took {:?}",
        start.elapsed()
    );

    // 2. Instant cancel_notify wakeup (< 1s!)
    let cancel_notify = Arc::new(Notify::new());
    let mut opts2 = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/hung_cancel.bin"),
        dir.path().to_path_buf(),
        "hung_cancel.bin",
    );
    opts2.desired_chunks = 1;
    opts2.cancel_notify = Some(Arc::clone(&cancel_notify));
    let cancel_tok = opts2.cancel_token.clone();
    let seen_bg2 = Arc::clone(&req_seen);
    let cn_bg = Arc::clone(&cancel_notify);

    let start2 = Instant::now();
    tokio::spawn(async move {
        seen_bg2.notified().await;
        cancel_tok.store(true, Ordering::Release);
        cn_bg.notify_waiters();
    });

    let err2 = download_http(opts2).await.unwrap_err();
    assert!(matches!(err2, NetError::Cancelled));
    assert!(
        start2.elapsed() < Duration::from_secs(2),
        "cancel_notify must wake immediately without waiting for 30s timeout, took {:?}",
        start2.elapsed()
    );
}

#[tokio::test]
async fn mode_a_opens_independent_tcp_sockets_per_worker() {
    use std::collections::HashSet;

    let total = 2 * 1024 * 1024usize;
    let payload: Arc<Vec<u8>> = Arc::new((0..total).map(|i| (i % 251) as u8).collect());
    let expected_sha = hex::encode(Sha256::digest(&*payload));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let distinct_peers = Arc::new(Mutex::new(HashSet::<std::net::SocketAddr>::new()));
    let peers_srv = Arc::clone(&distinct_peers);
    let payload_srv = Arc::clone(&payload);
    let barrier = Arc::new(tokio::sync::Barrier::new(4));

    tokio::spawn(async move {
        while let Ok((mut sock, peer)) = listener.accept().await {
            peers_srv.lock().insert(peer);
            let payload = Arc::clone(&payload_srv);
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut sock);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut range_hdr = String::new();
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
                        range_hdr = v.trim().to_string();
                    }
                }
                drop(reader);
                // Synchronize all 4 workers concurrently so they MUST hold 4 distinct open TCP sockets!
                let _ = tokio::time::timeout(Duration::from_secs(2), barrier.wait()).await;
                let spec = range_hdr.strip_prefix("bytes=").unwrap_or("0-0");
                let (s_s, e_s) = spec.split_once('-').unwrap_or(("0", "0"));
                let start: usize = s_s.parse().unwrap_or(0);
                let end: usize = e_s
                    .parse()
                    .unwrap_or(payload.len() - 1)
                    .min(payload.len() - 1);
                let slice = &payload[start..=end];
                let resp = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len(),
                    slice.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(slice).await;
            });
        }
    });

    let dir = tempdir().unwrap();
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/parallel4.bin"),
        dir.path().to_path_buf(),
        "parallel4.bin",
    );
    opts.total_bytes = total as u64;
    opts.supports_range = true;
    opts.desired_chunks = 4;
    opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));

    let out = download_http(opts).await.unwrap();
    assert!(out.used_multi_chunk);
    assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
    assert!(
        distinct_peers.lock().len() >= 4,
        "4 Mode A workers must open at least 4 genuinely distinct TCP sockets, saw {}",
        distinct_peers.lock().len()
    );
}

#[tokio::test]
async fn mode_a_straggler_stall_timeout_yields_to_healthy_peer_and_persists_bisect() {
    let _lock = straggler_timeout_test_lock().lock().await;
    struct StragglerGuard;
    impl Drop for StragglerGuard {
        fn drop(&mut self) {
            TEST_STRAGGLER_TIMEOUT_MS.store(0, Ordering::Relaxed);
        }
    }
    TEST_STRAGGLER_TIMEOUT_MS.store(150, Ordering::Relaxed);
    let _guard = StragglerGuard;

    let total = 2 * 1024 * 1024usize;
    let payload: Arc<Vec<u8>> = Arc::new((0..total).map(|i| ((i * 13) % 251) as u8).collect());
    let expected_sha = hex::encode(Sha256::digest(&*payload));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stalled_once = Arc::new(AtomicBool::new(false));
    let stalled_srv = Arc::clone(&stalled_once);
    let payload_srv = Arc::clone(&payload);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let payload = Arc::clone(&payload_srv);
            let stalled_srv = Arc::clone(&stalled_srv);
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut sock);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut range_hdr = String::new();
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
                        range_hdr = v.trim().to_string();
                    }
                }
                drop(reader);
                let spec = range_hdr.strip_prefix("bytes=").unwrap_or("0-0");
                let (s_s, e_s) = spec.split_once('-').unwrap_or(("0", "0"));
                let start: usize = s_s.parse().unwrap_or(0);
                let end: usize = e_s
                    .parse()
                    .unwrap_or(payload.len() - 1)
                    .min(payload.len() - 1);
                let slice = &payload[start..=end];
                let resp = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len(),
                    slice.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                if start == 0 && !stalled_srv.swap(true, Ordering::SeqCst) {
                    // Send first 4 KiB then stall forever so dynamic straggler timeout fires!
                    let _ = sock.write_all(&slice[..4096.min(slice.len())]).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                let _ = sock.write_all(slice).await;
            });
        }
    });

    let dir = tempdir().unwrap();
    let max_chunks_seen = Arc::new(AtomicUsize::new(0));
    let max_chunks_cb = Arc::clone(&max_chunks_seen);
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/straggler.bin"),
        dir.path().to_path_buf(),
        "straggler.bin",
    );
    opts.total_bytes = total as u64;
    opts.supports_range = true;
    opts.desired_chunks = 2;
    opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
    opts.on_progress = Some(Arc::new(move |upd| {
        max_chunks_cb.fetch_max(upd.chunks.len(), Ordering::SeqCst);
    }));

    let started = Instant::now();
    let out = download_http(opts).await.unwrap();
    assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "straggler failover must complete rapidly instead of stalling 30s, took {:?}",
        started.elapsed()
    );
    assert!(
        max_chunks_seen.load(Ordering::SeqCst) >= 2,
        "progress callback must observe chunk snapshots"
    );
}

#[tokio::test]
async fn single_stream_resume_restarts_cleanly_when_server_returns_encoded_206() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    let plain: Vec<u8> = (0..128 * 1024).map(|i| ((i * 31) % 251) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&plain));
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&plain).unwrap();
    let gz_body = Arc::new(gz.finish().unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let saw_ranged_req = Arc::new(AtomicUsize::new(0));
    let saw_unranged_req = Arc::new(AtomicUsize::new(0));
    let ranged_srv = Arc::clone(&saw_ranged_req);
    let unranged_srv = Arc::clone(&saw_unranged_req);
    let gz_srv = Arc::clone(&gz_body);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let ranged_srv = Arc::clone(&ranged_srv);
            let unranged_srv = Arc::clone(&unranged_srv);
            let gz_srv = Arc::clone(&gz_srv);
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut sock);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut has_range = false;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0
                        || line == "\r\n"
                        || line == "\n"
                    {
                        break;
                    }
                    if let Some((k, _)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("range")
                    {
                        has_range = true;
                    }
                }
                drop(reader);

                if has_range {
                    ranged_srv.fetch_add(1, Ordering::SeqCst);
                    // Broken CDN: replies 206 with Content-Encoding: gzip (sliced mid-gzip!)
                    let tail = &gz_srv[1024.min(gz_srv.len())..];
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Encoding: gzip\r\nContent-Range: bytes 1024-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        gz_srv.len() - 1,
                        gz_srv.len(),
                        tail.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(tail).await;
                } else {
                    unranged_srv.fetch_add(1, Ordering::SeqCst);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        gz_srv.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&gz_srv).await;
                }
            });
        }
    });

    let dir = tempdir().unwrap();
    // Seed an existing partial `.aetherpart` file so single-stream tries Range resume first
    let part_path = dir.path().join("encoded_resume.bin.aetherpart");
    std::fs::write(&part_path, &plain[..1024]).unwrap();

    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/encoded_resume.bin"),
        dir.path().to_path_buf(),
        "encoded_resume.bin",
    );
    opts.total_bytes = plain.len() as u64;
    opts.supports_range = true;
    opts.desired_chunks = 1; // Mode C single-stream

    let out = download_http(opts).await.unwrap();
    assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
    assert_eq!(
        saw_ranged_req.load(Ordering::SeqCst),
        1,
        "initial attempt should have probed Range resume"
    );
    assert_eq!(
        saw_unranged_req.load(Ordering::SeqCst),
        1,
        "encoded 206 resume MUST trigger clean unranged restart from byte 0"
    );
}

#[tokio::test]
async fn stream_first_keeps_brotli_response_unranged_and_decompresses_cleanly() {
    use std::io::Write as _;

    let plain: Vec<u8> = (0..640 * 1024).map(|i| ((i * 19) % 251) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&plain));
    let mut br_buf = Vec::new();
    {
        let mut bw = brotli::CompressorWriter::new(&mut br_buf, 4096, 4, 22);
        bw.write_all(&plain).unwrap();
    }
    let br_body = Arc::new(br_buf);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let br_srv = Arc::clone(&br_body);
    let ranged_requests = Arc::new(AtomicUsize::new(0));
    let ranged_srv = Arc::clone(&ranged_requests);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let br_srv = Arc::clone(&br_srv);
            let ranged_srv = Arc::clone(&ranged_srv);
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
                    if let Some((k, _)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("range")
                    {
                        ranged_srv.fetch_add(1, Ordering::SeqCst);
                    }
                }
                drop(reader);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Encoding: br\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    br_srv.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&br_srv).await;
            });
        }
    });

    let dir = tempdir().unwrap();
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/brotli_stream.bin"),
        dir.path().to_path_buf(),
        "brotli_stream.bin",
    );
    opts.total_bytes = 0; // trigger Mode B stream-first
    opts.supports_range = false;
    opts.desired_chunks = 4;
    opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));

    let out = download_http(opts).await.unwrap();
    assert!(
        !out.used_multi_chunk,
        "encoded Brotli stream must stay single-stream"
    );
    assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
    assert_eq!(
        ranged_requests.load(Ordering::SeqCst),
        0,
        "encoded Brotli stream must NOT issue Range probes or parallel Range workers"
    );
}

#[test]
fn stream_first_open_ended_206_content_range_star_returns_unknown_total() {
    use super::stream_first::resolve_stream_first_total_bytes;
    let tot = resolve_stream_first_total_bytes(206, 4096, Some("bytes 0-4095/*")).unwrap();
    assert_eq!(
        tot, 0,
        "bytes 0-N/* has unknown total and must NOT be treated as complete at slice length"
    );
    let known = resolve_stream_first_total_bytes(206, 4096, Some("bytes 0-4095/8192")).unwrap();
    assert_eq!(known, 8192);
}

#[tokio::test]
async fn mode_a_force_compressed_206_downshifts_cleanly_to_single_stream() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    // >2 MiB payload so Mode A multi-chunk starts with 4 workers.
    let plain: Vec<u8> = (0usize..(2 * 1024 * 1024 + 137))
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8)
        .collect();
    let expected_sha = hex::encode(sha2::Sha256::digest(&plain));
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&plain).unwrap();
    let gz_full = Arc::new(gz.finish().unwrap());
    let plain_len = plain.len();
    let saw_ranged_gzip = Arc::new(AtomicUsize::new(0));
    let saw_unranged = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let gz_srv = Arc::clone(&gz_full);
    let srg = Arc::clone(&saw_ranged_gzip);
    let su = Arc::clone(&saw_unranged);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let gz_c = Arc::clone(&gz_srv);
            let srg_c = Arc::clone(&srg);
            let su_c = Arc::clone(&su);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let is_head = req.starts_with("HEAD ");
                let has_range = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("range:"));
                if is_head {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {plain_len}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if has_range {
                    // Hostile intermediary ignores Accept-Encoding: identity and returns gzip on 206!
                    srg_c.fetch_add(1, Ordering::SeqCst);
                    let fake_slice = &gz_c[..gz_c.len().min(65536)];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Encoding: gzip\r\nContent-Range: bytes 0-{}/{plain_len}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        fake_slice.len() - 1,
                        fake_slice.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(fake_slice).await;
                } else {
                    // Single-stream fallback without Range gets the full gzipped payload
                    su_c.fetch_add(1, Ordering::SeqCst);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        gz_c.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&gz_c).await;
                }
            });
        }
    });

    let dir = tempdir().unwrap();
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/encoded.bin"),
        dir.path().to_path_buf(),
        "encoded.bin",
    );
    opts.total_bytes = plain_len as u64;
    opts.supports_range = true;
    opts.desired_chunks = 4;
    opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));

    let out = download_http(opts).await.unwrap();
    assert_eq!(
        compute_file_sha256(&out.final_path).unwrap(),
        expected_sha,
        "Mode A downshift from force-compressed 206 must produce byte-exact plaintext"
    );
    assert!(saw_ranged_gzip.load(Ordering::SeqCst) >= 1);
    assert!(saw_unranged.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn cross_origin_redirect_with_416_recovers_cleanly_to_byte_exact_file() {
    let payload = b"AetherDL redirect 416 recovery verification payload!".repeat(300);
    let expected_sha = hex::encode(sha2::Sha256::digest(&payload));

    // Target server rejects ranged request with 416, accepts fresh GET with 200 OK
    let dst_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst_port = dst_listener.local_addr().unwrap().port();
    let dst_payload = Arc::new(payload.clone());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = dst_listener.accept().await {
            let body = Arc::clone(&dst_payload);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let has_range = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("range:"));
                if has_range {
                    let resp = format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                }
            });
        }
    });

    // Redirector server (different port = different origin!) 302s to target
    let src_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let src_port = src_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = src_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{dst_port}/file.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempdir().unwrap();
    // Seed an oversized stale `.aetherpart` so single-stream tries a resume Range first -> 416 -> clean restart!
    let stale_part = aether_core::fs_io::part_path(&dir.path().join("redir.bin"));
    std::fs::write(&stale_part, vec![0xEEu8; payload.len() + 512]).unwrap();

    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{src_port}/start"),
        dir.path().to_path_buf(),
        "redir.bin",
    );
    opts.desired_chunks = 1;
    opts.supports_range = true;

    let out = download_http(opts).await.unwrap();
    assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
}

#[tokio::test]
async fn mode_a_and_mode_c_strong_etag_mutation_on_206_triggers_clean_restart() {
    // Two distinct 1.2 MiB versions of the same file with identical length but different strong ETags
    let total = 1_200_000usize;
    let payload_v1: Arc<Vec<u8>> =
        Arc::new((0..total).map(|i| ((i * 7 + 1) % 251) as u8).collect());
    let payload_v2: Arc<Vec<u8>> =
        Arc::new((0..total).map(|i| ((i * 19 + 5) % 251) as u8).collect());
    let sha_v2 = hex::encode(Sha256::digest(&*payload_v2));

    // Mode A server: very first Range request gets v1 (`"v1"`), all subsequent requests get v2 (`"v2"`).
    // Even if server ignores If-Range and still sends 206, Mode A MUST detect the strong ETag mismatch
    // and cleanly restart from byte 0 rather than splicing v1 + v2!
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    let req_seq_a = Arc::new(AtomicUsize::new(0));
    let v1_a = Arc::clone(&payload_v1);
    let v2_a = Arc::clone(&payload_v2);
    let seq_a_srv = Arc::clone(&req_seq_a);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener_a.accept().await {
            let v1 = Arc::clone(&v1_a);
            let v2 = Arc::clone(&v2_a);
            let seq = Arc::clone(&seq_a_srv);
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut sock);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut range_hdr = String::new();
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
                        range_hdr = v.trim().to_string();
                    }
                }
                drop(reader);
                let n = seq.fetch_add(1, Ordering::SeqCst);
                let (body, etag) = if n == 0 {
                    (&*v1, "\"v1\"")
                } else {
                    (&*v2, "\"v2\"")
                };
                if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                    let (s_s, e_s) = spec.split_once('-').unwrap_or(("0", ""));
                    let start: usize = s_s.parse().unwrap_or(0);
                    let end: usize = if e_s.is_empty() {
                        body.len() - 1
                    } else {
                        e_s.parse().unwrap_or(body.len() - 1).min(body.len() - 1)
                    };
                    let slice = &body[start..=end];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\nETag: {etag}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len(),
                        slice.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(slice).await;
                } else {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nETag: {etag}\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                }
            });
        }
    });

    let dir_a = tempdir().unwrap();
    let mut opts_a = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port_a}/mutating.bin"),
        dir_a.path().to_path_buf(),
        "mutating.bin",
    );
    opts_a.total_bytes = total as u64;
    opts_a.supports_range = true;
    opts_a.desired_chunks = 4;
    opts_a.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));

    let out_a = download_http(opts_a).await.unwrap();
    assert_eq!(
        compute_file_sha256(&out_a.final_path).unwrap(),
        sha_v2,
        "Mode A MUST cleanly restart on 206 strong ETag mismatch and produce byte-exact v2"
    );
    assert_eq!(out_a.etag, "\"v2\"");

    // Mode C resume: existing part has first half of v1 with ETag `"v1"`, server ignores If-Range
    // and replies 206 with ETag `"v2"` -> Mode C MUST unlink stale part and download clean v2!
    let dir_c = tempdir().unwrap();
    let stale_part = aether_core::fs_io::part_path(&dir_c.path().join("resume_mut.bin"));
    std::fs::write(&stale_part, &payload_v1[..total / 2]).unwrap();
    let mut opts_c = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port_a}/mutating.bin"),
        dir_c.path().to_path_buf(),
        "resume_mut.bin",
    );
    opts_c.total_bytes = total as u64;
    opts_c.supports_range = true;
    opts_c.desired_chunks = 1;
    opts_c.etag = "\"v1\"".into();
    let out_c = download_http(opts_c).await.unwrap();
    assert_eq!(
        compute_file_sha256(&out_c.final_path).unwrap(),
        sha_v2,
        "Mode C MUST reject 206 with mismatched strong ETag and restart cleanly from byte 0"
    );
    assert_eq!(out_c.etag, "\"v2\"");
}

#[tokio::test]
async fn mode_b_rejects_compressed_206_probe_and_detects_tail_zip_encryption() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    // Build a > 1.2 MiB ZIP archive whose FIRST entry is an unencrypted stored file (> 1.1 MiB,
    // so head 8 KiB shows NO encryption!), and whose SECOND entry at the tail is encrypted
    // (detectable ONLY via the tail-64 KiB Central Directory check, BUG-5)!
    let zip_bytes: Vec<u8> = {
        let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let plain_opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("00_plain_padding.bin", plain_opts).unwrap();
            let pad: Vec<u8> = (0..1_200_000usize)
                .map(|i| ((i * 13 + 7) % 251) as u8)
                .collect();
            zw.write_all(&pad).unwrap();

            let enc_opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored)
                .with_aes_encryption(zip::AesMode::Aes256, "s3cr3t");
            zw.start_file("99_secret.txt", enc_opts).unwrap();
            zw.write_all(b"top secret tail entry").unwrap();
            zw.finish().unwrap();
        }
        cursor.into_inner()
    };
    let expected_sha = hex::encode(Sha256::digest(&zip_bytes));
    let zip_arc = Arc::new(zip_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let zip_srv = Arc::clone(&zip_arc);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let body = Arc::clone(&zip_srv);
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

                if let Some(rh) = range_hdr {
                    // Background tail probe gets a force-compressed gzip 206 -> Mode B MUST reject
                    // the probe (BUG-4) and let Conn 0 finish uncompressed cleanly!
                    let spec = rh.strip_prefix("bytes=").unwrap_or("0-0");
                    let (s_s, e_s) = spec.split_once('-').unwrap_or(("0", "0"));
                    let start: usize = s_s.parse().unwrap_or(0);
                    let end: usize = e_s.parse().unwrap_or(body.len() - 1).min(body.len() - 1);
                    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
                    gz.write_all(&body[start..=end]).unwrap();
                    let gz_slice = gz.finish().unwrap();
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Encoding: gzip\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len(),
                        gz_slice.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&gz_slice).await;
                } else {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Type: application/zip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                }
            });
        }
    });

    let dir = tempdir().unwrap();
    let enc_notified = Arc::new(AtomicBool::new(false));
    let enc_cb_flag = Arc::clone(&enc_notified);
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/tail_enc.zip"),
        dir.path().to_path_buf(),
        "tail_enc.zip",
    );
    // Force Mode B (Stream-First: total_bytes == 0, desired_chunks > 1)
    opts.total_bytes = 0;
    opts.supports_range = false;
    opts.desired_chunks = 4;
    opts.host_caps = Some(Arc::new(RuntimeHostCapTable::new()));
    opts.on_encryption_detected = Some(Arc::new(move |_| {
        enc_cb_flag.store(true, Ordering::SeqCst);
    }));

    let out = download_http(opts).await.unwrap();
    assert_eq!(
        compute_file_sha256(&out.final_path).unwrap(),
        expected_sha,
        "Mode B must reject compressed 206 tail probe and deliver byte-exact uncompressed ZIP"
    );
    assert!(
        !out.used_stream_first_split,
        "compressed 206 probe must NOT activate dynamic multi-chunk split"
    );
    assert!(
        out.password_protected && enc_notified.load(Ordering::SeqCst),
        "Mode B MUST detect tail-64 KiB encrypted ZIP entry before completion"
    );
}

#[tokio::test]
async fn mode_c_http_decompression_bomb_aborts_on_first_attempt_without_retry() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    // 40 MiB of zeros compresses to ~40 KiB (~1024x -> exceeds 32 MiB floor + 1024x limit at 44 MiB!)
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    let chunk = vec![0u8; 1024 * 1024];
    for _ in 0..48 {
        gz.write_all(&chunk).unwrap();
    }
    let bomb_body = Arc::new(gz.finish().unwrap());
    assert!(bomb_body.len() < 64 * 1024);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_srv = Arc::clone(&hit_count);
    let body_srv = Arc::clone(&bomb_body);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hit_srv.fetch_add(1, Ordering::SeqCst);
            let body = Arc::clone(&body_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });

    let dir = tempdir().unwrap();
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/bomb.bin"),
        dir.path().to_path_buf(),
        "bomb.bin",
    );
    opts.desired_chunks = 1;

    let err = download_http(opts)
        .await
        .expect_err("HTTP decompression bomb MUST fail closed");
    assert!(
        matches!(err, NetError::DecompressionBomb(_)),
        "expected NetError::DecompressionBomb, got: {err:?}"
    );
    assert!(err.is_permanent());
    assert!(is_http_fatal_or_policy_error(&err));
    assert_eq!(
        hit_count.load(Ordering::SeqCst),
        1,
        "decompression bomb MUST abort on attempt 1 with ZERO retries!"
    );
}

#[tokio::test]
async fn sequential_write_pipeline_after_in_flight_error_clears_wbuf_and_never_writes_batch2() {
    let dir = tempdir().unwrap();
    let p = dir.path().join("seq_err.bin");
    let fp = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(&p)
        .unwrap();
    let mut writer = SequentialWritePipeline::new(fp, Vec::with_capacity(4096));

    // Simulate Batch 1 failing in-flight on a writable file handle
    let fp_in_flight = writer.fp.take().unwrap();
    writer.in_flight_bytes = 4096;
    writer.in_flight = Some(tokio::task::spawn_blocking(move || {
        (
            fp_in_flight,
            Vec::with_capacity(4096),
            Err(std::io::Error::other("simulated transient ENOSPC")),
            4096,
        )
    }));

    let mut wbuf = b"BATCH2_MUST_BE_CLEARED".to_vec();
    let err = writer
        .submit_and_drain(&mut wbuf)
        .await
        .expect_err("failed in-flight write must return Err");
    assert!(err.to_string().contains("Disk write failed"));
    assert!(
        wbuf.is_empty(),
        "submit_and_drain must clear wbuf when drain_in_flight fails"
    );
    assert!(writer.failed);
    assert_eq!(writer.pending_bytes(), 0);

    // Subsequent flush_all with non-empty wbuf must clear wbuf and NOT write to disk
    wbuf.extend_from_slice(b"RESIDUAL_BATCH2_MUST_NOT_WRITE");
    let flushed = writer
        .flush_all(&mut wbuf)
        .await
        .expect("flush_all on failed SequentialWritePipeline must short-circuit to Ok(0)");
    assert_eq!(flushed, 0);
    assert!(wbuf.is_empty());
    assert!(
        fs::read(&p).unwrap().is_empty(),
        "Batch 2 must never be written after Batch 1 failed"
    );

    // Subsequent submit_and_drain must also clear wbuf and error without writing
    wbuf.extend_from_slice(b"BATCH3_MUST_NOT_WRITE");
    assert!(writer.submit_and_drain(&mut wbuf).await.is_err());
    assert!(wbuf.is_empty());
    assert!(fs::read(&p).unwrap().is_empty());
}

#[tokio::test]
async fn mode_c_fast_transfer_emits_final_on_progress_after_flush_all() {
    let payload: Vec<u8> = (0..16_384usize).map(|i| (i & 0xFF) as u8).collect();
    let (url, _, _) = spawn_mock_http(MockServerCfg {
        payload: Arc::new(payload.clone()),
        etag: "\"fast-mode-c\"".into(),
        support_range: false,
        content_disposition: None,
        html_gate: false,
        delay_chunk0_ms: 0,
    })
    .await;

    let dir = tempdir().unwrap();
    let progress_events: Arc<Mutex<Vec<(u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let progress_cb_events = Arc::clone(&progress_events);

    let mut opts = HttpDownloadOptions::simple(url, dir.path().to_path_buf(), "fast_small.bin");
    opts.desired_chunks = 1;
    opts.on_progress = Some(Arc::new(move |u| {
        progress_cb_events
            .lock()
            .push((u.downloaded_bytes, u.total_bytes));
    }));

    let out = download_http(opts).await.unwrap();
    assert_eq!(out.downloaded_bytes, payload.len() as u64);
    let events = progress_events.lock().clone();
    assert!(
        !events.is_empty(),
        "sub-100ms Mode C transfer MUST emit final on_progress after flush_all"
    );
    assert_eq!(
        events.last().copied(),
        Some((payload.len() as u64, payload.len() as u64)),
        "final Mode C on_progress must report exact flushed written bytes"
    );
}

fn straggler_timeout_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[test]
fn http_last_modified_mismatch_compares_http_dates_and_falls_back_to_strings() {
    // Same instant in IMF-fixdate vs RFC 850 format MUST NOT mismatch
    assert!(!http_last_modified_mismatch(
        "Wed, 21 Oct 2015 07:28:00 GMT",
        "Wednesday, 21-Oct-15 07:28:00 GMT"
    ));
    // Different timestamps MUST mismatch
    assert!(http_last_modified_mismatch(
        "Wed, 21 Oct 2015 07:28:00 GMT",
        "Thu, 22 Oct 2015 07:28:00 GMT"
    ));
    // Empty side never mismatches
    assert!(!http_last_modified_mismatch(
        "",
        "Wed, 21 Oct 2015 07:28:00 GMT"
    ));
    assert!(!http_last_modified_mismatch(
        "Wed, 21 Oct 2015 07:28:00 GMT",
        ""
    ));
    // Non-HTTP-date fallback to trimmed string equality
    assert!(!http_last_modified_mismatch(" 2026-01-01 ", "2026-01-01"));
    assert!(http_last_modified_mismatch("2026-01-01", "2026-01-02"));
}

#[tokio::test]
async fn last_modified_mismatch_on_http_206_triggers_clean_restart_across_all_three_http_modes() {
    const LM_V1: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
    const LM_V2: &str = "Thu, 22 Oct 2015 07:28:00 GMT";

    // 1. Mode C (single_stream): resumed Range request receives HTTP 206 with changed Last-Modified
    //    (and no ETag) -> must discard stale `.aetherpart` and restart cleanly with v2!
    {
        let v1 = vec![0x11u8; 64 * 1024];
        let v2 = Arc::new(vec![0x22u8; 64 * 1024]);
        let v2_srv = Arc::clone(&v2);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let body = Arc::clone(&v2_srv);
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
                    // Ignore If-Range on purpose to simulate a server that blindly serves 206
                    // for the mutated v2 file with an updated Last-Modified header!
                    if let Some(rv) = hdrs.get("range")
                        && let Some(spec) = rv.strip_prefix("bytes=")
                    {
                        let (s_s, e_s) = spec.split_once('-').unwrap_or((spec, ""));
                        let start: usize = s_s.parse().unwrap_or(0);
                        let end: usize = if e_s.is_empty() {
                            body.len() - 1
                        } else {
                            e_s.parse().unwrap_or(body.len() - 1).min(body.len() - 1)
                        };
                        let slice = &body[start..=end];
                        let resp = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nLast-Modified: {LM_V2}\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len(),
                            slice.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    } else {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nLast-Modified: {LM_V2}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&body).await;
                    }
                });
            }
        });

        let dir = tempdir().unwrap();
        let part = dir.path().join("lm_mode_c.bin.aetherpart");
        fs::write(&part, &v1[..16 * 1024]).unwrap();

        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/file"),
            dir.path().to_path_buf(),
            "lm_mode_c.bin",
        );
        opts.desired_chunks = 1;
        opts.supports_range = true;
        opts.total_bytes = v1.len() as u64;
        opts.last_modified = LM_V1.into();
        let out = download_http(opts).await.unwrap();
        assert_eq!(
            fs::read(&out.final_path).unwrap(),
            *v2,
            "Mode C must restart cleanly on Last-Modified 206 mismatch instead of splicing v1+v2"
        );
        assert_eq!(out.last_modified, LM_V2);
    }

    // 2. Mode A (multi_chunk): worker 0 receives LM_V1 (v1), worker 1 receives LM_V2 (v2) on 206
    //    (no ETag) -> must detect Last-Modified mismatch, discard spliced bytes, and finish pure v2!
    {
        let total = 2 * 1024 * 1024usize;
        let v1 = Arc::new(vec![0x33u8; total]);
        let v2 = Arc::new(vec![0x44u8; total]);
        let mutated = Arc::new(AtomicBool::new(false));
        let v1_srv = Arc::clone(&v1);
        let v2_srv = Arc::clone(&v2);
        let mut_srv = Arc::clone(&mutated);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let v1 = Arc::clone(&v1_srv);
                let v2 = Arc::clone(&v2_srv);
                let mut_flag = Arc::clone(&mut_srv);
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
                    let use_v2 = mut_flag.load(Ordering::Acquire);
                    if let Some(rv) = hdrs.get("range")
                        && let Some(spec) = rv.strip_prefix("bytes=")
                    {
                        let (s_s, e_s) = spec.split_once('-').unwrap_or((spec, ""));
                        let start: usize = s_s.parse().unwrap_or(0);
                        let end: usize = if e_s.is_empty() {
                            total - 1
                        } else {
                            e_s.parse().unwrap_or(total - 1).min(total - 1)
                        };
                        let serve_v2 = use_v2 || start > 0;
                        if serve_v2 {
                            mut_flag.store(true, Ordering::Release);
                        }
                        let (body, lm) = if serve_v2 { (&v2, LM_V2) } else { (&v1, LM_V1) };
                        let slice = &body[start..=end];
                        let resp = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nLast-Modified: {lm}\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            slice.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    } else {
                        mut_flag.store(true, Ordering::Release);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nLast-Modified: {LM_V2}\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&v2).await;
                    }
                });
            }
        });

        let dir = tempdir().unwrap();
        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/file"),
            dir.path().to_path_buf(),
            "lm_mode_a.bin",
        );
        opts.desired_chunks = 2;
        opts.supports_range = true;
        opts.total_bytes = total as u64;
        opts.last_modified = LM_V1.into();
        let out = download_http(opts).await.unwrap();
        assert_eq!(
            fs::read(&out.final_path).unwrap(),
            *v2,
            "Mode A must restart cleanly on Last-Modified 206 mismatch without splicing v1+v2"
        );
    }

    // 3. Mode B (stream_first): Conn 0 receives 200 with LM_V1, background tail probe receives 206
    //    with LM_V2 (no ETag) -> probe MUST reject split so Conn 0 finishes consistent v1!
    {
        let total = 2 * 1024 * 1024usize;
        let v1 = Arc::new(vec![0x55u8; total]);
        let v2 = Arc::new(vec![0x66u8; total]);
        let v1_srv = Arc::clone(&v1);
        let v2_srv = Arc::clone(&v2);
        let probe_seen = Arc::new(AtomicBool::new(false));
        let probe_srv = Arc::clone(&probe_seen);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let v1 = Arc::clone(&v1_srv);
                let v2 = Arc::clone(&v2_srv);
                let pflag = Arc::clone(&probe_srv);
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
                    if let Some(rv) = hdrs.get("range")
                        && let Some(spec) = rv.strip_prefix("bytes=")
                    {
                        pflag.store(true, Ordering::Release);
                        let (s_s, e_s) = spec.split_once('-').unwrap_or((spec, ""));
                        let start: usize = s_s.parse().unwrap_or(0);
                        let end: usize = if e_s.is_empty() {
                            total - 1
                        } else {
                            e_s.parse().unwrap_or(total - 1).min(total - 1)
                        };
                        let slice = &v2[start..=end];
                        let resp = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nLast-Modified: {LM_V2}\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            slice.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    } else {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nLast-Modified: {LM_V1}\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        for ch in v1.chunks(64 * 1024) {
                            if sock.write_all(ch).await.is_err() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                    }
                });
            }
        });

        let dir = tempdir().unwrap();
        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/file"),
            dir.path().to_path_buf(),
            "lm_mode_b.bin",
        );
        opts.desired_chunks = 4;
        opts.supports_range = false;
        opts.total_bytes = 0; // Forces Mode B (Stream-First)
        let out = download_http(opts).await.unwrap();
        assert!(
            probe_seen.load(Ordering::Acquire),
            "expected Stream-First tail probe"
        );
        assert!(
            !out.used_stream_first_split,
            "Stream-First probe MUST reject split when Last-Modified mismatches on HTTP 206"
        );
        assert_eq!(
            fs::read(&out.final_path).unwrap(),
            *v1,
            "Mode B must finish consistent v1 stream without splicing v2 probe bytes"
        );
    }
}

#[tokio::test]
async fn throttled_token_bucket_resets_stall_timer_and_does_not_falsely_stall() {
    let _lock = straggler_timeout_test_lock().lock().await;
    struct StragglerGuard;
    impl Drop for StragglerGuard {
        fn drop(&mut self) {
            TEST_STRAGGLER_TIMEOUT_MS.store(0, Ordering::Relaxed);
        }
    }
    // Set straggler stall timeout to 200ms while throttling total bandwidth so each worker's
    // `limiter.consume_async()` legitimately sleeps > 250ms between network reads!
    TEST_STRAGGLER_TIMEOUT_MS.store(200, Ordering::Relaxed);
    let _guard = StragglerGuard;

    let total = 2 * 1024 * 1024usize;
    let payload: Arc<Vec<u8>> = Arc::new((0..total).map(|i| ((i * 23 + 5) & 0xFF) as u8).collect());
    let (url, _, _) = spawn_mock_http(MockServerCfg {
        payload: Arc::clone(&payload),
        etag: "\"throttled-ok\"".into(),
        support_range: true,
        content_disposition: None,
        html_gate: false,
        delay_chunk0_ms: 0,
    })
    .await;

    let dir = tempdir().unwrap();
    let mut opts = HttpDownloadOptions::simple(url, dir.path().to_path_buf(), "throttled.bin");
    opts.desired_chunks = 2;
    opts.supports_range = true;
    opts.total_bytes = total as u64;
    // 2.5 MiB/s with 2 workers -> ~800ms total download across many throttled sleeps > 200ms!
    opts.limiter = Arc::new(TokenBucketLimiter::new(2_500_000));

    let out = download_http(opts)
        .await
        .expect("throttled multi-chunk must NOT falsely stall");
    assert_eq!(fs::read(&out.final_path).unwrap(), *payload);
}

#[tokio::test]
async fn http_decompression_bomb_discards_buffered_bytes_in_single_stream_and_stream_first() {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    // 40 MiB of zeros compresses to ~40 KiB (~1000x > DEFAULT_DECOMPRESS_RATIO_FLOOR_BYTES=32MiB
    // and > 1024x? Let's use 48 MiB -> ~48 KiB -> > 1024x and > 32 MiB floor!).
    let bomb_wire = Arc::new({
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        let chunk = vec![0u8; 64 * 1024];
        for _ in 0..768 {
            // 48 MiB zeros -> ~48 KiB gzip (~1024x ratio, triggers BoundedDecompressSink at 32 MiB / ratio)
            gz.write_all(&chunk).unwrap();
        }
        // Extra 8 MiB -> 56 MiB zeros (~56 KiB gzip -> >1024x guaranteed!)
        for _ in 0..128 {
            gz.write_all(&chunk).unwrap();
        }
        gz.finish().unwrap()
    });
    assert!(
        (bomb_wire.len() as u64) * 1024 < 56 * 1024 * 1024,
        "gzip bomb must exceed 1024x ratio (wire={})",
        bomb_wire.len()
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let wire_srv = Arc::clone(&bomb_wire);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let body = Arc::clone(&wire_srv);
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
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });

    // 1. Mode C (single_stream, desired_chunks = 1)
    let dir_c = tempdir().unwrap();
    let mut opts_c = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/bomb_c"),
        dir_c.path().to_path_buf(),
        "bomb_c.bin",
    );
    opts_c.desired_chunks = 1;
    let err_c = download_http(opts_c)
        .await
        .expect_err("Mode C must abort HTTP gzip decompression bomb");
    assert!(
        matches!(err_c, NetError::DecompressionBomb(_)),
        "expected NetError::DecompressionBomb in Mode C, got: {err_c:?}"
    );
    assert!(!dir_c.path().join("bomb_c.bin").exists());
    let part_c_len = fs::metadata(dir_c.path().join("bomb_c.bin.aetherpart"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert!(
        part_c_len < 36 * 1024 * 1024,
        "Mode C must discard buffered bomb bytes instead of flushing full 56 MiB (got {part_c_len})"
    );

    // 2. Mode B (stream_first, desired_chunks = 4, unknown total)
    let dir_b = tempdir().unwrap();
    let mut opts_b = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/bomb_b"),
        dir_b.path().to_path_buf(),
        "bomb_b.bin",
    );
    opts_b.desired_chunks = 4;
    let err_b = download_http(opts_b)
        .await
        .expect_err("Mode B must abort HTTP gzip decompression bomb");
    assert!(
        matches!(err_b, NetError::DecompressionBomb(_)),
        "expected NetError::DecompressionBomb in Mode B, got: {err_b:?}"
    );
    assert!(!dir_b.path().join("bomb_b.bin").exists());
    let part_b_len = fs::metadata(dir_b.path().join("bomb_b.bin.aetherpart"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert!(
        part_b_len < 36 * 1024 * 1024,
        "Mode B must discard buffered bomb bytes instead of flushing full 56 MiB (got {part_b_len})"
    );
}

#[tokio::test]
async fn strong_etag_downgrade_or_omission_on_206_enforces_last_modified_across_modes() {
    const ETAG_V1: &str = "\"strong-v1\"";
    const WEAK_ETAG_V2: &str = "W/\"weak-v2\"";
    const LM_V1: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
    const LM_V2: &str = "Thu, 22 Oct 2015 07:28:00 GMT";

    // 1. Mode C (single_stream): initial had strong ETag + LM_V1; subsequent 206 downgrades to
    //    weak ETag OR omits ETag while changing Last-Modified to LM_V2 -> MUST restart cleanly!
    for (case_label, resp_etag_hdr) in [
        ("weak_etag", format!("ETag: {WEAK_ETAG_V2}\r\n")),
        ("omitted_etag", String::new()),
    ] {
        let v1 = vec![0x11u8; 64 * 1024];
        let v2 = Arc::new(vec![0x22u8; 64 * 1024]);
        let v2_srv = Arc::clone(&v2);
        let etag_hdr_srv = Arc::new(resp_etag_hdr);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let body = Arc::clone(&v2_srv);
                let eh = Arc::clone(&etag_hdr_srv);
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
                    if let Some(rv) = hdrs.get("range")
                        && let Some(spec) = rv.strip_prefix("bytes=")
                    {
                        let (s_s, e_s) = spec.split_once('-').unwrap_or((spec, ""));
                        let start: usize = s_s.parse().unwrap_or(0);
                        let end: usize = if e_s.is_empty() {
                            body.len() - 1
                        } else {
                            e_s.parse().unwrap_or(body.len() - 1).min(body.len() - 1)
                        };
                        let slice = &body[start..=end];
                        let resp = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\n{eh}Last-Modified: {LM_V2}\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len(),
                            slice.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    } else {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\n{eh}Last-Modified: {LM_V2}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&body).await;
                    }
                });
            }
        });

        let dir = tempdir().unwrap();
        let fname = format!("etag_downgrade_c_{case_label}.bin");
        fs::write(
            dir.path().join(format!("{fname}.aetherpart")),
            &v1[..16 * 1024],
        )
        .unwrap();

        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/file"),
            dir.path().to_path_buf(),
            &fname,
        );
        opts.desired_chunks = 1;
        opts.supports_range = true;
        opts.total_bytes = v1.len() as u64;
        opts.etag = ETAG_V1.into();
        opts.last_modified = LM_V1.into();
        let out = download_http(opts).await.unwrap();
        assert_eq!(
            fs::read(&out.final_path).unwrap(),
            *v2,
            "Mode C ({case_label}) must enforce Last-Modified when 206 omits or weakens ETag"
        );
        assert_eq!(out.last_modified, LM_V2);
    }

    // 2. Mode A (multi_chunk): initial strong ETag + LM_V1; worker 1 receives 206 with weak ETag
    //    and LM_V2 -> MUST detect mismatch and restart cleanly to byte-exact v2!
    {
        let total = 2 * 1024 * 1024usize;
        let v1 = Arc::new(vec![0x33u8; total]);
        let v2 = Arc::new(vec![0x44u8; total]);
        let mutated = Arc::new(AtomicBool::new(false));
        let v1_srv = Arc::clone(&v1);
        let v2_srv = Arc::clone(&v2);
        let mut_srv = Arc::clone(&mutated);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let v1 = Arc::clone(&v1_srv);
                let v2 = Arc::clone(&v2_srv);
                let mut_flag = Arc::clone(&mut_srv);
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
                    let use_v2 = mut_flag.load(Ordering::Acquire);
                    if let Some(rv) = hdrs.get("range")
                        && let Some(spec) = rv.strip_prefix("bytes=")
                    {
                        let (s_s, e_s) = spec.split_once('-').unwrap_or((spec, ""));
                        let start: usize = s_s.parse().unwrap_or(0);
                        let end: usize = if e_s.is_empty() {
                            total - 1
                        } else {
                            e_s.parse().unwrap_or(total - 1).min(total - 1)
                        };
                        let serve_v2 = use_v2 || start > 0;
                        if serve_v2 {
                            mut_flag.store(true, Ordering::Release);
                        }
                        let (body, etag_hdr, lm) = if serve_v2 {
                            (&v2, format!("ETag: {WEAK_ETAG_V2}\r\n"), LM_V2)
                        } else {
                            (&v1, format!("ETag: {ETAG_V1}\r\n"), LM_V1)
                        };
                        let slice = &body[start..=end];
                        let resp = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\n{etag_hdr}Last-Modified: {lm}\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            slice.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    } else {
                        mut_flag.store(true, Ordering::Release);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nETag: {WEAK_ETAG_V2}\r\nLast-Modified: {LM_V2}\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&v2).await;
                    }
                });
            }
        });

        let dir = tempdir().unwrap();
        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/file"),
            dir.path().to_path_buf(),
            "etag_downgrade_a.bin",
        );
        opts.desired_chunks = 2;
        opts.supports_range = true;
        opts.total_bytes = total as u64;
        opts.etag = ETAG_V1.into();
        opts.last_modified = LM_V1.into();
        let out = download_http(opts).await.unwrap();
        assert_eq!(
            fs::read(&out.final_path).unwrap(),
            *v2,
            "Mode A must restart cleanly when 206 weakens ETag and mismatches Last-Modified"
        );
    }

    // 3. Mode B (stream_first): Conn 0 receives 200 with strong ETag + LM_V1; tail probe receives
    //    206 with omitted ETag + LM_V2 -> probe MUST reject split so Conn 0 finishes consistent v1!
    {
        let total = 2 * 1024 * 1024usize;
        let v1 = Arc::new(vec![0x55u8; total]);
        let v2 = Arc::new(vec![0x66u8; total]);
        let v1_srv = Arc::clone(&v1);
        let v2_srv = Arc::clone(&v2);
        let probe_seen = Arc::new(AtomicBool::new(false));
        let probe_srv = Arc::clone(&probe_seen);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let v1 = Arc::clone(&v1_srv);
                let v2 = Arc::clone(&v2_srv);
                let pflag = Arc::clone(&probe_srv);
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
                    if let Some(rv) = hdrs.get("range")
                        && let Some(spec) = rv.strip_prefix("bytes=")
                    {
                        pflag.store(true, Ordering::Release);
                        let (s_s, e_s) = spec.split_once('-').unwrap_or((spec, ""));
                        let start: usize = s_s.parse().unwrap_or(0);
                        let end: usize = if e_s.is_empty() {
                            total - 1
                        } else {
                            e_s.parse().unwrap_or(total - 1).min(total - 1)
                        };
                        let slice = &v2[start..=end];
                        // Omit ETag on 206 while changing Last-Modified
                        let resp = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nLast-Modified: {LM_V2}\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            slice.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    } else {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nETag: {ETAG_V1}\r\nLast-Modified: {LM_V1}\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        for ch in v1.chunks(64 * 1024) {
                            if sock.write_all(ch).await.is_err() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                    }
                });
            }
        });

        let dir = tempdir().unwrap();
        let mut opts = HttpDownloadOptions::simple(
            format!("http://127.0.0.1:{port}/file"),
            dir.path().to_path_buf(),
            "etag_downgrade_b.bin",
        );
        opts.desired_chunks = 4;
        opts.supports_range = false;
        opts.total_bytes = 0; // Forces Mode B (Stream-First)
        let out = download_http(opts).await.unwrap();
        assert!(
            probe_seen.load(Ordering::Acquire),
            "expected Stream-First tail probe"
        );
        assert!(
            !out.used_stream_first_split,
            "Stream-First probe MUST reject split when 206 omits ETag and mismatches Last-Modified"
        );
        assert_eq!(
            fs::read(&out.final_path).unwrap(),
            *v1,
            "Mode B must finish consistent v1 stream without splicing v2 bytes"
        );
    }
}

#[test]
fn build_initial_chunks_handles_small_and_zero_totals_without_underflow() {
    use super::multi_chunk::build_initial_chunks;

    assert!(build_initial_chunks(0, 8).is_empty());

    let small = build_initial_chunks(10, 32);
    assert_eq!(small.len(), 10);
    assert_eq!(small.first().unwrap().start, 0);
    assert_eq!(small.last().unwrap().end, 9);
    for (i, c) in small.iter().enumerate() {
        assert_eq!(c.id, i as u32);
        assert_eq!(c.start, i as u64);
        assert_eq!(c.end, i as u64);
        assert_eq!(c.current, c.start);
    }

    let uneven = build_initial_chunks(100, 3);
    assert_eq!(uneven.len(), 3);
    assert_eq!(uneven[0].start, 0);
    assert_eq!(uneven[0].end + 1, uneven[1].start);
    assert_eq!(uneven[1].end + 1, uneven[2].start);
    assert_eq!(uneven[2].end, 99);
}

#[tokio::test]
async fn single_stream_unknown_total_206_slices_complete_without_truncation() {
    let payload = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".to_vec();
    let payload_arc = Arc::new(payload.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let p_srv = payload_arc.clone();

    tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let range_start = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("range") {
                        let s = v.trim().strip_prefix("bytes=")?;
                        let (a, _) = s.split_once('-')?;
                        a.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);

            if range_start >= p_srv.len() {
                let hdr = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    p_srv.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                break;
            }
            let slice_end = (range_start + 10).min(p_srv.len()) - 1;
            let slice = &p_srv[range_start..=slice_end];
            // Unknown total `*` in Content-Range!
            let hdr = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {range_start}-{slice_end}/*\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                slice.len()
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(slice).await;
        }
    });

    let dir = tempdir().unwrap();
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/unknown206.bin"),
        dir.path().to_path_buf(),
        "unknown206.bin",
    );
    opts.desired_chunks = 1;
    let out = download_http(opts).await.unwrap();
    assert_eq!(
        fs::read(&out.final_path).unwrap(),
        payload,
        "unknown-length 206 bytes .../* slices must assemble complete payload without truncation"
    );
}

#[tokio::test]
async fn single_stream_unlinks_preallocated_full_length_part_without_saved_chunks() {
    let payload = b"REAL-PAYLOAD-BYTES-1234567890".to_vec();
    let payload_arc = Arc::new(payload.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let p_srv = payload_arc.clone();

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                p_srv.len()
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(&p_srv).await;
        }
    });

    let dir = tempdir().unwrap();
    let target = dir.path().join("prealloc.bin");
    let part = aether_core::fs_io::part_path(&target);
    // Simulate a crashed preallocated multi-chunk `.aetherpart` filled with zeros & 0 saved chunks
    fs::write(&part, vec![0u8; payload.len()]).unwrap();

    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/prealloc.bin"),
        dir.path().to_path_buf(),
        "prealloc.bin",
    );
    opts.desired_chunks = 1;
    opts.supports_range = true;
    opts.total_bytes = payload.len() as u64;
    let out = download_http(opts).await.unwrap();
    assert_eq!(
        fs::read(&out.final_path).unwrap(),
        payload,
        "zero-filled preallocated full-length part without saved chunks must be redownloaded"
    );
}
