// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Integration tests for `aether-net`: HTTP probing & redirect security, Mode A/B/C
//! transfer verification (step-down, HTTP 416, live encryption callback), MEGA API +
//! parallel AES-128-CTR streaming + HTTP 509 prefix truncation, encrypted ZIP & nested
//! archive extraction, and yt-dlp adapter execution/cancellation.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use aether_core::fs_io::compute_file_sha256;
use aether_core::models::RouteSpec;
use aether_net::archives::{
    detect_archive_file_encryption, extract_archive, ArchiveError, ExtractOptions,
};
use aether_net::client::{probe_http, send_with_redirects, build_http_client, HttpClientConfig};
use aether_net::http_engine::{download_http, HttpDownloadOptions, RuntimeHostCapTable};
use aether_net::limiter::TokenBucketLimiter;
use aether_net::mega::{
    compute_mega_file_mac, make_ctr_keystream, make_mega_raw_key, mega_b64encode,
    resolve_mega_url, split_file_key, stream_mega_file, MegaDownloadOptions,
};
use aether_net::NetError;
use aes::Aes128;
use cipher::{BlockModeEncrypt, KeyIvInit};
use http::Method;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

fn make_deterministic_bytes(len: usize, seed: usize) -> (Vec<u8>, String) {
    let data: Vec<u8> = (0..len)
        .map(|i| (((i + seed).wrapping_mul(167) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    let hash = hex::encode(Sha256::digest(&data));
    (data, hash)
}

#[tokio::test]
async fn probe_http_head_405_falls_back_to_range_and_follows_redirect_with_cookies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_cookie = Arc::new(Mutex::new(String::new()));
    let seen_cookie_srv = seen_cookie.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen_cookie_srv = seen_cookie_srv.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut sock);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let parts: Vec<&str> = req_line.split_whitespace().collect();
                let method = parts.first().copied().unwrap_or("GET");
                let path = parts.get(1).copied().unwrap_or("/");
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

                if path == "/start" {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: /final\r\nSet-Cookie: sess=tok99; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if let Some(ck) = hdrs.get("cookie") {
                    *seen_cookie_srv.lock() = ck.clone();
                }
                if method == "HEAD" {
                    let resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                // Range: bytes=0-0 -> 206 Partial Content with RFC 5987 filename & strong ETag
                let resp = concat!(
                    "HTTP/1.1 206 Partial Content\r\n",
                    "Content-Type: application/zip\r\n",
                    "Accept-Ranges: bytes\r\n",
                    "Content-Range: bytes 0-0/5242880\r\n",
                    "Content-Length: 1\r\n",
                    "ETag: \"strong-etag-1\"\r\n",
                    "Content-Disposition: attachment; filename*=UTF-8''release%20v2.zip\r\n",
                    "Connection: close\r\n\r\nX"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let probe = probe_http(
        &format!("http://127.0.0.1:{port}/start"),
        &HashMap::new(),
        None,
        None,
    )
    .await
    .unwrap();

    assert_eq!(probe.status_code, 206);
    assert_eq!(probe.content_length, 5_242_880);
    assert!(probe.supports_range);
    assert_eq!(probe.filename, "release v2.zip");
    assert_eq!(probe.etag, "\"strong-etag-1\"");
    assert_eq!(probe.resolved_cookie_header, "sess=tok99");
    assert_eq!(*seen_cookie.lock(), "sess=tok99");
    assert!(probe.final_url.ends_with("/final"));
}

#[tokio::test]
async fn send_with_redirects_blocks_unsupported_scheme_and_excess_hops() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.contains("GET /badscheme ") {
                    "HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let client = build_http_client(&HttpClientConfig::default()).unwrap();
    let err_scheme = send_with_redirects(
        &client,
        Method::GET,
        &format!("http://127.0.0.1:{port}/badscheme"),
        &HashMap::new(),
        true,
        None,
        None,
    )
    .await;
    assert!(matches!(err_scheme, Err(NetError::PermanentHttp { status: 403, .. })));

    let err_loop = send_with_redirects(
        &client,
        Method::GET,
        &format!("http://127.0.0.1:{port}/loop"),
        &HashMap::new(),
        true,
        None,
        None,
    )
    .await;
    assert!(err_loop.is_err());
}

#[tokio::test]
async fn mode_a_concurrency_stepdown_on_503_succeeds_via_single_stream() {
    let (payload, expected_sha) = make_deterministic_bytes(1_500_000, 11);
    let payload_arc = Arc::new(payload);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let active_conns = Arc::new(AtomicUsize::new(0));
    let active_srv = active_conns.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let payload = payload_arc.clone();
            let active_srv = active_srv.clone();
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

                // Reject all ranged multi-chunk requests with 503; accept plain single-stream GET!
                let cur = active_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if hdrs.contains_key("range") && cur > 1 {
                    let _ = sock
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    active_srv.fetch_sub(1, Ordering::SeqCst);
                    return;
                }
                if hdrs.contains_key("range") {
                    // Reject even 1 ranged socket with 503 to force full step-down N -> N/2 -> 1!
                    let _ = sock
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    active_srv.fetch_sub(1, Ordering::SeqCst);
                    return;
                }

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&payload).await;
                active_srv.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    let dir = tempdir().unwrap();
    let caps = Arc::new(RuntimeHostCapTable::new());
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/strict.bin"),
        dir.path().to_path_buf(),
        "strict.bin",
    );
    opts.total_bytes = 1_500_000;
    opts.supports_range = true;
    opts.desired_chunks = 4;
    opts.host_caps = Some(caps.clone());

    let out = download_http(opts).await.unwrap();
    assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
    assert_eq!(caps.get_cap(&["127.0.0.1"]), Some(1));
}

#[tokio::test]
async fn mode_c_single_stream_handles_http_416_oversized_and_live_encryption_callback() {
    // Build a synthetic encrypted ZIP header payload (>= 128 bytes)
    let mut enc_zip = vec![0u8; 256];
    enc_zip[0..4].copy_from_slice(b"PK\x03\x04");
    enc_zip[6..8].copy_from_slice(&0x0001u16.to_le_bytes()); // GP flag bit 0 = encrypted
    enc_zip[26..28].copy_from_slice(&6u16.to_le_bytes());
    enc_zip[30..36].copy_from_slice(b"sec.tx");
    let expected_sha = hex::encode(Sha256::digest(&enc_zip));
    let payload = Arc::new(enc_zip);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let payload_srv = payload.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let payload = payload_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("Range: bytes=") {
                    // Return 416 with true total size
                    let resp = format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&payload).await;
            });
        }
    });

    let dir = tempdir().unwrap();
    // Plant an oversized .aetherpart (512 bytes > 256 bytes true size) to trigger HTTP 416 reset!
    fs::write(dir.path().join("secret.zip.aetherpart"), vec![0xFFu8; 512]).unwrap();

    let enc_detected = Arc::new(AtomicBool::new(false));
    let enc_flag = enc_detected.clone();
    let mut opts = HttpDownloadOptions::simple(
        format!("http://127.0.0.1:{port}/secret.zip"),
        dir.path().to_path_buf(),
        "secret.zip",
    );
    opts.desired_chunks = 1;
    opts.supports_range = true;
    opts.on_encryption_detected = Some(Arc::new(move |_| {
        enc_flag.store(true, Ordering::SeqCst);
    }));

    let out = download_http(opts).await.unwrap();
    assert!(out.password_protected);
    assert!(enc_detected.load(Ordering::SeqCst));
    assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);
}

#[tokio::test]
async fn mega_parallel_streaming_decryption_and_509_contiguous_prefix_truncation() {
    let aes_key_seed: [u8; 16] = [
        0x2b, 0x3b, 0x43, 0x53, 0x63, 0x73, 0x8b, 0x9b, 0xab, 0xab, 0xec, 0xed, 0xae, 0xaf, 0x71,
        0x70,
    ];
    let iv_nonce_seed: [u8; 8] = [0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02];

    // 2.5 MiB plaintext (> 2 MiB MEGA parallel threshold) -> compute valid 64-bit condensed CBC-MAC
    let (plaintext, expected_sha) = make_deterministic_bytes(2_500_000, 42);
    let expected_mac = compute_mega_file_mac(&plaintext, &aes_key_seed, &iv_nonce_seed);
    let raw_key = make_mega_raw_key(&aes_key_seed, &iv_nonce_seed, &expected_mac);
    let (aes_key, iv_nonce, parsed_mac) = split_file_key(&raw_key).unwrap();
    assert_eq!(parsed_mac, expected_mac);
    let key_b64 = mega_b64encode(&raw_key);

    // Build encrypted MEGA attribute JSON ("MEGA{\"n\":\"mega_test.bin\"}")
    let mut attr_plain = b"MEGA{\"n\":\"mega_test.bin\"}".to_vec();
    while !attr_plain.len().is_multiple_of(16) {
        attr_plain.push(0);
    }
    let mut attr_ct = attr_plain.clone();
    let mut cbc_enc = cbc::Encryptor::<Aes128>::new((&aes_key).into(), (&[0u8; 16]).into());
    for chunk in attr_ct.as_chunks_mut::<16>().0 {
        let mut blk = aes::Block::default();
        blk.copy_from_slice(chunk);
        cbc_enc.encrypt_block(&mut blk);
        chunk.copy_from_slice(&blk);
    }
    let attr_b64 = mega_b64encode(&attr_ct);

    let mut enc = make_ctr_keystream(&aes_key, &iv_nonce, 0);
    let ciphertext = Arc::new(enc.decrypt_copy(&plaintext));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let force_509_upper = Arc::new(AtomicBool::new(false));
    let ct_srv = ciphertext.clone();
    let attr_srv = attr_b64.clone();
    let f509_srv = force_509_upper.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let ct = ct_srv.clone();
            let attr_b64 = attr_srv.clone();
            let f509 = f509_srv.clone();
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
                let clen: usize = hdrs
                    .get("content-length")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                if clen > 0 {
                    let mut body = vec![0u8; clen];
                    let _ = reader.read_exact(&mut body).await;
                }
                drop(reader);

                if req_line.starts_with("POST /cs") {
                    let body = format!(
                        r#"[{{"g":"http://127.0.0.1:{port}/blob","s":{},"at":"{attr_b64}"}}]"#,
                        ct.len()
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }

                // GET /blob with Range
                if let Some(rv) = hdrs.get("range")
                    && let Some(spec) = rv.strip_prefix("bytes=") {
                        let (s_s, e_s) = spec.split_once('-').unwrap_or((spec, ""));
                        let start: usize = s_s.parse().unwrap_or(0);
                        let end: usize = if e_s.is_empty() {
                            ct.len() - 1
                        } else {
                            e_s.parse().unwrap_or(ct.len() - 1).min(ct.len() - 1)
                        };
                        if f509.load(Ordering::SeqCst) && start > 0 {
                            let resp = "HTTP/1.1 509 Bandwidth Limit Exceeded\r\nX-MEGA-Time-Left: 180\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            return;
                        }
                        let slice = &ct[start..=end];
                        let resp = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            ct.len(),
                            slice.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                        return;
                    }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    ct.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&ct).await;
            });
        }
    });

    let mega_url = format!("https://mega.nz/file/TestId01#{key_b64}");
    let api_url = format!("http://127.0.0.1:{port}/cs");

    // 1. Resolve via JSON-RPC
    let items = resolve_mega_url(&mega_url, &RouteSpec::direct(), Some(&api_url))
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].filename, "mega_test.bin");
    assert_eq!(items[0].size_bytes, 2_500_000);

    // 2. Parallel multi-chunk streaming decryption -> byte-exact SHA-256!
    let dir = tempdir().unwrap();
    let out = stream_mega_file(MegaDownloadOptions {
        download_id: "m1".into(),
        url: mega_url.clone(),
        resolved_url: items[0].resolved_url.clone(),
        save_dir: dir.path().to_path_buf(),
        filename: items[0].filename.clone(),
        expected_size: items[0].size_bytes,
        max_chunks: 4,
        route: RouteSpec::direct(),
        limiter: Arc::new(TokenBucketLimiter::new(0)),
        pause_token: Arc::new(AtomicBool::new(false)),
        cancel_token: Arc::new(AtomicBool::new(false)),
        pause_notify: None,
        cancel_notify: None,
        on_progress: None,
        on_metadata: None,
        on_encryption_detected: None,
        api_url_override: Some(api_url.clone()),
        persisted_downloaded_bytes: None,
    })
    .await
    .unwrap();
    assert!(out.used_parallel);
    assert_eq!(compute_file_sha256(&out.final_path).unwrap(), expected_sha);

    // 3. HTTP 509 on upper chunk -> MegaQuotaExceeded(180s, exact=true) AND crash-safe prefix truncation!
    let dir2 = tempdir().unwrap();
    force_509_upper.store(true, Ordering::SeqCst);
    let err = stream_mega_file(MegaDownloadOptions {
        download_id: "m2".into(),
        url: mega_url,
        resolved_url: String::new(),
        save_dir: dir2.path().to_path_buf(),
        filename: "mega_test.bin".into(),
        expected_size: 2_500_000,
        max_chunks: 4,
        route: RouteSpec::direct(),
        limiter: Arc::new(TokenBucketLimiter::new(0)),
        pause_token: Arc::new(AtomicBool::new(false)),
        cancel_token: Arc::new(AtomicBool::new(false)),
        pause_notify: None,
        cancel_notify: None,
        on_progress: None,
        on_metadata: None,
        on_encryption_detected: None,
        api_url_override: Some(api_url),
        persisted_downloaded_bytes: None,
    })
    .await
    .unwrap_err();
    match err {
        NetError::MegaQuotaExceeded {
            wait_seconds,
            exact,
        } => {
            assert_eq!(wait_seconds, 180.0);
            assert!(exact);
        }
        other => panic!("expected MegaQuotaExceeded, got {other:?}"),
    }
    let part2 = dir2.path().join("mega_test.bin.aetherpart");
    let part2_len = fs::metadata(&part2).map(|m| m.len()).unwrap_or(0);
    assert!(
        part2_len < 2_500_000,
        "preallocated .aetherpart MUST be truncated to contiguous prefix (< 2.5 MiB), got {part2_len}"
    );
}

#[test]
fn encrypted_zip_password_loop_and_bounded_nested_unwrap() {
    let dir = tempdir().unwrap();

    // 1. Password-protected AES-256 ZIP created natively with `zip` crate
    let enc_zip = dir.path().join("locked.zip");
    {
        let f = File::create(&enc_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default()
            .with_aes_encryption(zip::AesMode::Aes256, "s3cr3t!");
        zw.start_file("secret.txt", opts).unwrap();
        zw.write_all(b"decrypted-aes-zip-content").unwrap();
        zw.finish().unwrap();
    }
    assert_eq!(detect_archive_file_encryption(&enc_zip), Some(true));

    // No passwords -> PasswordRequired
    let r_none = extract_archive(
        &enc_zip,
        &ExtractOptions {
            passwords: vec![],
            disable_external_tools: true,
            ..Default::default()
        },
    );
    assert!(matches!(r_none, Err(ArchiveError::PasswordRequired(_))));

    // Wrong password only -> WrongPassword
    let r_wrong = extract_archive(
        &enc_zip,
        &ExtractOptions {
            passwords: vec!["wrong1".into(), "wrong2".into()],
            disable_external_tools: true,
            ..Default::default()
        },
    );
    assert!(matches!(r_wrong, Err(ArchiveError::WrongPassword(_))));

    // Priority list containing wrong + right -> succeeds!
    let out = extract_archive(
        &enc_zip,
        &ExtractOptions {
            passwords: vec!["wrong1".into(), "s3cr3t!".into()],
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fs::read_to_string(out.join("secret.txt")).unwrap(),
        "decrypted-aes-zip-content"
    );

    // 2. Bounded nested archive unwrap: outer.zip -> inner.zip -> leaf.txt
    let inner_bytes = {
        let mut cur = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            zw.start_file("leaf.txt", SimpleFileOptions::default()).unwrap();
            zw.write_all(b"nested-unwrap-ok").unwrap();
            zw.finish().unwrap();
        }
        cur.into_inner()
    };
    let outer_zip = dir.path().join("outer.zip");
    {
        let f = File::create(&outer_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("inner.zip", SimpleFileOptions::default()).unwrap();
        zw.write_all(&inner_bytes).unwrap();
        zw.finish().unwrap();
    }
    let out_outer = extract_archive(
        &outer_zip,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fs::read_to_string(out_outer.join("inner/leaf.txt")).unwrap(),
        "nested-unwrap-ok"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn ytdlp_adapter_parses_progress_and_supports_cooperative_cancel() {
    use aether_net::adapters::{download_ytdlp, YtdlpOptions};
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let dir = tempdir().unwrap();
    let mock_bin = dir.path().join("mock-yt-dlp");
    let out_file = dir.path().join("clip.mp4");
    let script = format!(
        "#!/bin/sh\n\
         echo 'AETHER_PROG|512000|1024000|NA|256000|2|clip.mp4'\n\
         echo 'AETHER_PROG|1024000|1024000|NA|512000|0|clip.mp4'\n\
         printf 'FAKE_MP4' > '{}'\n\
         echo 'AETHER_FILE:{}'\n",
        out_file.display(),
        out_file.display()
    );
    fs::write(&mock_bin, script).unwrap();
    fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let max_seen = Arc::new(AtomicUsize::new(0));
    let max_cb = max_seen.clone();
    let res = download_ytdlp(YtdlpOptions {
        url: "https://example.com/watch?v=123".into(),
        save_dir: dir.path().to_path_buf(),
        filename: "clip.mp4".into(),
        format_id: "best".into(),
        ydl_format_spec: String::new(),
        container: "mp4".into(),
        codec: "auto".into(),
        is_live: false,
        live_from_start: false,
        cookies_browser: "none".into(),
        cookies_file: String::new(),
        route: RouteSpec::direct(),
        chunks_per_download: 4,
        speed_limit_kbps: 0,
        known_total_bytes: 0,
        pause_token: Arc::new(AtomicBool::new(false)),
        cancel_token: Arc::new(AtomicBool::new(false)),
        pause_notify: None,
        cancel_notify: None,
        on_progress: Some(Arc::new(move |u| {
            max_cb.fetch_max(u.downloaded_bytes as usize, Ordering::SeqCst);
        })),
        ytdlp_bin_override: Some(mock_bin),
    })
    .await
    .unwrap();

    assert_eq!(res, out_file);
    assert_eq!(max_seen.load(Ordering::SeqCst), 1_024_000);

    // Cooperative cancel kills long-running yt-dlp child cleanly and wakes immediately via cancel_notify
    let slow_bin = dir.path().join("slow-yt-dlp");
    let ready_marker = dir.path().join("slow-yt-dlp.ready");
    fs::write(
        &slow_bin,
        format!("#!/bin/sh\ntouch '{}'\nsleep 30\n", ready_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&slow_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_notify = Arc::new(tokio::sync::Notify::new());
    let cancel_bg = cancel.clone();
    let cancel_notify_bg = cancel_notify.clone();
    let ready_poll = ready_marker.clone();
    tokio::spawn(async move {
        for _ in 0..40 {
            if ready_poll.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        cancel_bg.store(true, Ordering::SeqCst);
        cancel_notify_bg.notify_waiters();
    });
    let err = download_ytdlp(YtdlpOptions {
        url: "https://example.com/watch?v=slow".into(),
        save_dir: dir.path().to_path_buf(),
        filename: "slow.mp4".into(),
        format_id: "best".into(),
        ydl_format_spec: String::new(),
        container: "mp4".into(),
        codec: "auto".into(),
        is_live: false,
        live_from_start: false,
        cookies_browser: "none".into(),
        cookies_file: String::new(),
        route: RouteSpec::direct(),
        chunks_per_download: 1,
        speed_limit_kbps: 0,
        known_total_bytes: 0,
        pause_token: Arc::new(AtomicBool::new(false)),
        cancel_token: cancel,
        pause_notify: None,
        cancel_notify: Some(cancel_notify),
        on_progress: None,
        ytdlp_bin_override: Some(slow_bin),
    })
    .await
    .unwrap_err();
    assert!(matches!(err, NetError::Cancelled));
}

#[cfg(unix)]
#[tokio::test]
async fn ytdlp_adapter_parses_stderr_progress_across_ticks_and_preserves_last_error() {
    use aether_net::adapters::{download_ytdlp, YtdlpOptions};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();

    // 1. Real yt-dlp under `--print` emits `AETHER_PROG|...` on stderr and `AETHER_FILE:...`
    //    on stdout. Split a progress line across the 250ms select! tick to prove cancel-safety.
    let mock_bin = dir.path().join("mock-yt-dlp-stderr");
    let out_file = dir.path().join("stderr_clip.mp4");
    let script = format!(
        "#!/bin/sh\n\
         printf 'AETHER_PROG|512000|' >&2\n\
         sleep 0.25\n\
         printf '1024000|NA|256000|2|stderr_clip.mp4\\n' >&2\n\
         echo 'AETHER_PROG|1024000|1024000|NA|512000|0|stderr_clip.mp4' >&2\n\
         printf 'FAKE_MP4' > '{}'\n\
         echo 'AETHER_FILE:{}'\n",
        out_file.display(),
        out_file.display()
    );
    fs::write(&mock_bin, script).unwrap();
    fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let seen_updates = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
    let seen_cb = seen_updates.clone();
    let res = download_ytdlp(YtdlpOptions {
        url: "https://example.com/watch?v=stderr".into(),
        save_dir: dir.path().to_path_buf(),
        filename: "stderr_clip.mp4".into(),
        format_id: "best".into(),
        ydl_format_spec: String::new(),
        container: "mp4".into(),
        codec: "auto".into(),
        is_live: false,
        live_from_start: false,
        cookies_browser: "none".into(),
        cookies_file: String::new(),
        route: RouteSpec::direct(),
        chunks_per_download: 4,
        speed_limit_kbps: 0,
        known_total_bytes: 0,
        pause_token: Arc::new(AtomicBool::new(false)),
        cancel_token: Arc::new(AtomicBool::new(false)),
        pause_notify: None,
        cancel_notify: None,
        on_progress: Some(Arc::new(move |u| {
            seen_cb.lock().push((u.downloaded_bytes, u.total_bytes));
        })),
        ytdlp_bin_override: Some(mock_bin),
    })
    .await
    .unwrap();

    assert_eq!(res, out_file);
    let updates = seen_updates.lock().clone();
    assert_eq!(
        updates,
        vec![(512_000, 1_024_000), (1_024_000, 1_024_000)],
        "expected both partial-across-tick and final stderr progress callbacks: {updates:?}"
    );

    // 2. Trailing `AETHER_PROG|...` on stderr MUST NOT clobber real `ERROR:` messages
    let err_bin = dir.path().join("mock-yt-dlp-stderr-err");
    let err_script = "#!/bin/sh\n\
        echo 'ERROR: Video unavailable' >&2\n\
        echo 'AETHER_PROG|256000|1024000|NA|128000|6|fail.mp4' >&2\n\
        exit 1\n";
    fs::write(&err_bin, err_script).unwrap();
    fs::set_permissions(&err_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let err_prog = Arc::new(AtomicUsize::new(0));
    let err_prog_cb = err_prog.clone();
    let err = download_ytdlp(YtdlpOptions {
        url: "https://example.com/watch?v=err".into(),
        save_dir: dir.path().to_path_buf(),
        filename: "fail.mp4".into(),
        format_id: "best".into(),
        ydl_format_spec: String::new(),
        container: "mp4".into(),
        codec: "auto".into(),
        is_live: false,
        live_from_start: false,
        cookies_browser: "none".into(),
        cookies_file: String::new(),
        route: RouteSpec::direct(),
        chunks_per_download: 1,
        speed_limit_kbps: 0,
        known_total_bytes: 0,
        pause_token: Arc::new(AtomicBool::new(false)),
        cancel_token: Arc::new(AtomicBool::new(false)),
        pause_notify: None,
        cancel_notify: None,
        on_progress: Some(Arc::new(move |u| {
            err_prog_cb.fetch_max(u.downloaded_bytes as usize, Ordering::SeqCst);
        })),
        ytdlp_bin_override: Some(err_bin),
    })
    .await
    .unwrap_err();

    assert_eq!(err_prog.load(Ordering::SeqCst), 256_000);
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("ERROR: Video unavailable"),
        "AETHER_PROG| on stderr must never clobber last_stderr: {err_msg}"
    );
}
