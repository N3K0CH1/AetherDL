// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! End-to-end integration tests for `aether-engine`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Cursor, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aether_core::database::Database;
use aether_core::models::{DownloadItem, DownloadStatus, GrabbedItem};
use aether_engine::{AetherEngine, EngineEvent};
use aether_resolvers::bencode::{BencodeValue, bencode};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipWriter};

// ── Local Mock HTTP Range / Status Server ──────────────────────────────────────────────────

#[derive(Clone)]
enum MockRoute {
    File {
        data: Arc<Vec<u8>>,
        content_type: String,
        etag: String,
        delay_ms: u64,
    },
    QuotaOnceThenFile {
        attempts: Arc<AtomicUsize>,
        retry_after: u64,
        data: Arc<Vec<u8>>,
    },
    Status {
        code: u16,
        content_type: String,
        body: String,
    },
}

async fn start_mock_http_server(routes: HashMap<String, MockRoute>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let routes = Arc::new(routes);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let routes = Arc::clone(&routes);
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let parts: Vec<&str> = req_line.split_whitespace().collect();
                if parts.len() < 2 {
                    return;
                }
                let method = parts[0].to_string();
                let path = parts[1].split('?').next().unwrap_or("/").to_string();

                let mut range_hdr: Option<String> = None;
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

                let Some(route) = routes.get(&path) else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                };

                let (data, content_type, etag, delay_ms) = match route {
                    MockRoute::File {
                        data,
                        content_type,
                        etag,
                        delay_ms,
                    } => (
                        Arc::clone(data),
                        content_type.clone(),
                        etag.clone(),
                        *delay_ms,
                    ),
                    MockRoute::QuotaOnceThenFile {
                        attempts,
                        retry_after,
                        data,
                    } => {
                        let prev = attempts.fetch_add(1, Ordering::SeqCst);
                        if prev == 0 {
                            let resp = format!(
                                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {retry_after}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                        (
                            Arc::clone(data),
                            "application/octet-stream".to_string(),
                            "\"quota-ok\"".to_string(),
                            0,
                        )
                    }
                    MockRoute::Status {
                        code,
                        content_type,
                        body,
                    } => {
                        let reason = match *code {
                            200 => "OK",
                            403 => "Forbidden",
                            410 => "Gone",
                            _ => "Error",
                        };
                        let resp = format!(
                            "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        if !method.eq_ignore_ascii_case("HEAD") {
                            let _ = stream.write_all(body.as_bytes()).await;
                        }
                        return;
                    }
                };

                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }

                let total = data.len();
                if method.eq_ignore_ascii_case("HEAD") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {total}\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    return;
                }

                if let Some(ref rh) = range_hdr
                    && let Some(spec) = rh.strip_prefix("bytes=")
                    && let Some((s_str, e_str)) = spec.split_once('-')
                {
                    let start: usize = s_str.parse().unwrap_or(0);
                    let end: usize = if e_str.is_empty() {
                        total.saturating_sub(1)
                    } else {
                        e_str
                            .parse()
                            .unwrap_or(total.saturating_sub(1))
                            .min(total.saturating_sub(1))
                    };
                    if start <= end && end < total {
                        let slice = &data[start..=end];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{end}/{total}\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                            slice.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(slice).await;
                        return;
                    }
                }

                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {total}\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&data).await;
            });
        }
    });

    port
}

async fn wait_until<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    pred()
}

fn make_test_engine(dir: &std::path::Path) -> Arc<AetherEngine> {
    let db_path = dir.join("aether.db");
    let engine = AetherEngine::open(&db_path).unwrap();
    engine
        .update_settings(|s| {
            s.download_dir = dir.join("downloads").to_string_lossy().into_owned();
            s.auto_discover_local_proxies = false;
            s.notifications = false;
            s.chunks_per_download = 4;
            s.max_concurrent = 4;
        })
        .unwrap();
    engine
}

fn build_zip_bytes(inner_path: &str, content: &[u8], password: Option<&str>) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cursor);
        let mut opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        if let Some(pw) = password {
            opts = opts.with_aes_encryption(AesMode::Aes256, pw);
        }
        zw.start_file(inner_path, opts).unwrap();
        zw.write_all(content).unwrap();
        zw.finish().unwrap();
    }
    cursor.into_inner()
}

fn build_sample_torrent_bytes() -> Vec<u8> {
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), BencodeValue::Int(65536));
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(b"distro.iso".to_vec()),
    );
    info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xAB; 80]));
    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(b"http://tracker.example.org/announce".to_vec()),
    );
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    bencode(&BencodeValue::Dict(root))
}

// ── Test 1: End-to-end Multi-Chunk HTTP Download + Persistence + SHA-256 + Tombstone ───────

#[tokio::test]
async fn end_to_end_multichunk_http_download_sha256_persistence_and_delete_tombstone() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    // 2.2 MiB deterministic binary payload (> CHUNK_THRESHOLD_BYTES = 1 MiB)
    let mut payload = vec![0u8; 2_300_000];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8;
    }
    let expected_sha256 = hex::encode(Sha256::digest(&payload));

    let mut routes = HashMap::new();
    routes.insert(
        "/bigfile.bin".into(),
        MockRoute::File {
            data: Arc::new(payload.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"v1-big\"".into(),
            delay_ms: 0,
        },
    );
    let port = start_mock_http_server(routes).await;

    let engine = make_test_engine(dir.path());
    engine.start_background_tasks();

    let mut item = DownloadItem::new(
        format!("http://127.0.0.1:{port}/bigfile.bin"),
        "bigfile.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.total_bytes = payload.len() as u64;
    item.supports_range = true;
    item.extra_headers
        .insert("Cookie".into(), "session=supersecret".into());
    item.extra_headers
        .insert("Authorization".into(), "Bearer tok123".into());
    let dl_id = item.id.clone();

    engine.enqueue_items(vec![item]).unwrap();

    let done = wait_until(Duration::from_secs(15), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == dl_id && d.status == DownloadStatus::Completed)
    })
    .await;
    assert!(done, "multi-chunk HTTP download did not complete in time");

    // Verify exact file bytes on disk
    let final_file = dl_dir.join("bigfile.bin");
    assert!(final_file.is_file());
    assert_eq!(fs::read(&final_file).unwrap(), payload);

    // Verify sensitive headers were scrubbed upon completion
    {
        let raw_map = engine.downloads.read();
        let stored = raw_map.get(&dl_id).unwrap();
        assert!(!stored.extra_headers.contains_key("Cookie"));
        assert!(!stored.extra_headers.contains_key("Authorization"));
        assert_eq!(stored.downloaded_bytes, payload.len() as u64);
    }

    // Verify SHA-256 computation & SQLite persistence across fresh Database reopen
    let computed = engine.compute_sha256(&dl_id).await.unwrap();
    assert_eq!(computed, expected_sha256);

    let persisted = engine.db.load_downloads().unwrap();
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].sha256, expected_sha256);
    assert_eq!(persisted[0].status, DownloadStatus::Completed);

    let reopened = Database::open(&dir.path().join("aether.db")).unwrap();
    let reopened_rows = reopened.load_downloads().unwrap();
    assert_eq!(reopened_rows.len(), 1);
    assert_eq!(reopened_rows[0].sha256, expected_sha256);
    drop(reopened);

    // Clone persisted row before deleting to test tombstone resurrection guard
    let stale_copy = persisted[0].clone();

    // Remove download with delete_file = true
    assert!(engine.remove_download(&dl_id, true).await);
    assert!(!final_file.exists(), "target file must be deleted on disk");
    assert!(engine.snapshot().downloads.is_empty());
    assert!(engine.db.load_downloads().unwrap().is_empty());

    // Tombstone guard blocks stale worker resurrection when allow_resurrect = false
    engine.db.upsert_download(&stale_copy, false).unwrap();
    assert!(
        engine.db.load_downloads().unwrap().is_empty(),
        "tombstone must prevent resurrection"
    );

    engine.shutdown().await;
    // Shutdown must be idempotent
    engine.shutdown().await;
}

// ── Test 2: LinkGrabber Pattern Expansion, Rename, Sort, Clear Race Immunity & Import ──────

#[tokio::test]
async fn grabber_pattern_expansion_sort_clear_race_immunity_and_import_bytes() {
    let dir = tempdir().unwrap();
    let mut routes = HashMap::new();
    for i in 1..=3 {
        routes.insert(
            format!("/ep0{i}.bin"),
            MockRoute::File {
                data: Arc::new(vec![i as u8; 4096]),
                content_type: "application/octet-stream".into(),
                etag: format!("\"ep0{i}\""),
                delay_ms: 0,
            },
        );
    }
    routes.insert(
        "/slow.bin".into(),
        MockRoute::File {
            data: Arc::new(vec![9u8; 2048]),
            content_type: "application/octet-stream".into(),
            etag: "\"slow\"".into(),
            delay_ms: 350,
        },
    );
    let port = start_mock_http_server(routes).await;

    let engine = make_test_engine(dir.path());

    // 1. Pattern expansion `[01-03]`
    let accepted = engine.grab_links_from_text(
        &format!("http://127.0.0.1:{port}/ep[01-03].bin"),
        Some(false),
    );
    assert_eq!(accepted, 3);

    let all_ready = wait_until(Duration::from_secs(10), || {
        let snap = engine.grabber_snapshot();
        snap.analyzing_count == 0 && snap.items.len() == 3
    })
    .await;
    assert!(all_ready, "expected 3 expanded grabbed items");

    // 2. Rename & directory controls
    let first_id = engine.grabber_snapshot().items[0].id.clone();
    engine.grabber_rename(&first_id, "custom_episode_1.mkv");
    engine.grabber_set_item_dir(&first_id, "/tmp/custom-dir");
    {
        let snap = engine.grabber_snapshot();
        let renamed = snap.items.iter().find(|g| g.id == first_id).unwrap();
        assert_eq!(renamed.filename, "custom_episode_1.mkv");
        assert_eq!(renamed.category, "video");
        assert_eq!(renamed.save_dir, "/tmp/custom-dir");
    }

    // 3. Sort fastest (debrid -> fast -> standard -> throttled -> error)
    {
        let mut g = engine.grabbed.write();
        g.clear();
        let mut g_err = GrabbedItem::error("https://bad.test/a".into(), "404".into(), false);
        g_err.speed_tier = "fast".into();
        let mut g_thr = GrabbedItem::ready("https://rapidgator.net/file/1".into(), "rg.rar".into());
        g_thr.speed_tier = "throttled".into();
        let mut g_std = GrabbedItem::ready("https://example.org/std.bin".into(), "std.bin".into());
        g_std.speed_tier = "standard".into();
        let mut g_fast = GrabbedItem::ready("https://gofile.io/d/abc".into(), "gf.zip".into());
        g_fast.speed_tier = "fast".into();
        let mut g_deb = GrabbedItem::ready("https://rdeb.io/d/xyz".into(), "deb.iso".into());
        g_deb.speed_tier = "debrid".into();
        g.extend([g_err, g_thr, g_std, g_fast, g_deb]);
    }
    engine.grabber_sort_fastest();
    let order: Vec<String> = engine
        .grabber_snapshot()
        .items
        .into_iter()
        .map(|g| g.filename)
        .collect();
    assert_eq!(order, vec!["deb.iso", "gf.zip", "std.bin", "rg.rar", "a"]);
    assert_eq!(engine.grabber_clear_errors(), 1);
    assert_eq!(engine.grabber_snapshot().items.len(), 4);

    // 4. `grabber_clear()` race immunity against an in-flight slow analyzer!
    engine.grabber_clear();
    let slow_cnt =
        engine.grab_links_from_text(&format!("http://127.0.0.1:{port}/slow.bin"), Some(false));
    assert_eq!(slow_cnt, 1);
    // Clear immediately while the 350ms server probe is still in-flight
    tokio::time::sleep(Duration::from_millis(50)).await;
    engine.grabber_clear();

    let settled = wait_until(Duration::from_secs(5), || {
        engine.grabber_snapshot().analyzing_count == 0
    })
    .await;
    assert!(settled);
    assert!(
        engine.grabber_snapshot().items.is_empty(),
        "stale in-flight analyzer MUST NOT repopulate cleared grabber"
    );

    // 5. `import_file_bytes`: binary rejection + UTF-16LE + valid/corrupt `.torrent`
    let rej_ext = engine.import_file_bytes("installer.exe", b"MZ\x90\x00\x03\x00");
    assert_eq!(rej_ext.accepted_urls, 0);
    assert!(rej_ext.rejected_reason.is_some());

    let rej_nul = engine.import_file_bytes("links.txt", b"https://example.com/a.bin\x00binary");
    assert_eq!(rej_nul.accepted_urls, 0);
    assert!(rej_nul.rejected_reason.is_some());

    let bad_tor = engine.import_file_bytes("broken.torrent", b"not-bencode");
    assert_eq!(bad_tor.accepted_urls, 0);
    assert!(bad_tor.rejected_reason.is_some());

    let good_tor = engine.import_file_bytes("distro.torrent", &build_sample_torrent_bytes());
    assert_eq!(good_tor.accepted_urls, 1);
    assert!(good_tor.rejected_reason.is_none());
    assert!(
        engine
            .grabber_snapshot()
            .items
            .iter()
            .any(|g| g.engine == "torrent" && g.filename == "distro.iso")
    );

    // UTF-16LE BOM text file with URL
    let utf16_text = format!("http://127.0.0.1:{port}/ep01.bin\r\n");
    let mut utf16_bytes = vec![0xFF, 0xFE];
    for u in utf16_text.encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    let ok_u16 = engine.import_file_bytes("unicode.urls", &utf16_bytes);
    assert_eq!(ok_u16.accepted_urls, 1);
    assert!(ok_u16.rejected_reason.is_none());

    engine.shutdown().await;
}

// ── Test 3: Quota Cooldown + Auto-Resume + `always_proxy` Fail-Closed Behavior ─────────────

#[tokio::test]
async fn quota_cooldown_auto_resume_and_always_proxy_fail_closed() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    let payload = b"QUOTA-RECOVERED-PAYLOAD-AetherDL".to_vec();
    let attempts = Arc::new(AtomicUsize::new(0));
    let mut routes = HashMap::new();
    routes.insert(
        "/rate_limited.bin".into(),
        MockRoute::QuotaOnceThenFile {
            attempts: Arc::clone(&attempts),
            retry_after: 120,
            data: Arc::new(payload.clone()),
        },
    );
    let port = start_mock_http_server(routes).await;

    let engine = make_test_engine(dir.path());
    engine.start_background_tasks();

    let mut item = DownloadItem::new(
        format!("http://127.0.0.1:{port}/rate_limited.bin"),
        "rate_limited.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.host_key = "mega".into();
    let dl_id = item.id.clone();

    engine.enqueue_items(vec![item]).unwrap();

    // First attempt hits 429 Retry-After -> item pauses with quota_reset_at > 0 and active cooldown
    let paused_on_quota =
        wait_until(Duration::from_secs(10), || {
            engine.snapshot().downloads.iter().any(|d| {
                d.id == dl_id && d.status == DownloadStatus::Paused && d.quota_reset_at > 0.0
            })
        })
        .await;
    assert!(
        paused_on_quota,
        "item should pause cleanly on HTTP 429 quota"
    );
    assert!(engine.quotas.is_route_cooling("mega", "direct").is_some());

    // `start_all()` must keep actively cooling items paused
    assert_eq!(engine.start_all(), 0);
    assert_eq!(
        engine.downloads.read().get(&dl_id).unwrap().status,
        DownloadStatus::Paused
    );

    // Under `always_proxy` with 0 healthy proxies:
    // 1) Clearing cooldown MUST NOT auto-resume a remote quota-paused item (fail-closed!),
    //    while loopback items still stay paused while their own direct cooldown is active.
    engine
        .update_settings(|s| {
            s.proxy_mode = "always_proxy".into();
            s.quota_auto_resume = true;
        })
        .unwrap();
    let mut remote_paused = DownloadItem::new(
        "https://rapidgator.net/file/1/failclosed.bin".into(),
        "failclosed.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    remote_paused.status = DownloadStatus::Paused;
    remote_paused.host_key = "rapidgator".into();
    remote_paused.quota_reset_at = aether_core::models::unix_now_f64() + 120.0;
    let remote_paused_id = remote_paused.id.clone();
    engine.db.upsert_download(&remote_paused, true).unwrap();
    engine
        .downloads
        .write()
        .insert(remote_paused_id.clone(), remote_paused);
    engine.quotas.clear_cooldown("rapidgator", None);
    assert!(!engine.reconcile_quota_auto_resume());
    assert_eq!(
        engine
            .downloads
            .read()
            .get(&remote_paused_id)
            .unwrap()
            .status,
        DownloadStatus::Paused,
        "always_proxy with 0 healthy proxies MUST keep remote quota-paused item paused"
    );
    assert_eq!(
        engine.downloads.read().get(&dl_id).unwrap().status,
        DownloadStatus::Paused,
        "actively cooling loopback item MUST remain paused until its direct cooldown clears"
    );

    // 2) Enqueueing a remote URL under always_proxy with 0 proxies fails closed immediately
    let remote_item = DownloadItem::new(
        "https://example.com/secret.bin".into(),
        "secret.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    let remote_id = remote_item.id.clone();
    engine.enqueue_items(vec![remote_item]).unwrap();
    let remote_failed = wait_until(Duration::from_secs(5), || {
        engine.snapshot().downloads.iter().any(|d| {
            d.id == remote_id
                && d.status == DownloadStatus::Failed
                && d.error.to_ascii_lowercase().contains("proxy")
        })
    })
    .await;
    assert!(
        remote_failed,
        "always_proxy with 0 proxies must fail closed"
    );

    // 3) Direct FTP under always_proxy fails closed
    let mut ftp_item = DownloadItem::new(
        "ftp://ftp.example.org/pub/a.iso".into(),
        "a.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    ftp_item.engine = "ftp".into();
    let ftp_id = ftp_item.id.clone();
    engine.enqueue_items(vec![ftp_item]).unwrap();
    let ftp_failed = wait_until(Duration::from_secs(5), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == ftp_id && d.status == DownloadStatus::Failed)
    })
    .await;
    assert!(ftp_failed, "direct FTP must fail closed under always_proxy");

    // 4) Capture open under always_proxy with 0 proxies fails closed
    let cap_out = engine
        .open_capture_for_url("https://example.com/download", None, None)
        .await;
    assert!(!cap_out.opened);
    assert!(cap_out.error.is_some());

    // 5) Restore `proxy_mode = "off"` & clear cooldown -> quota auto-resume wakes item and completes on attempt 2!
    let _ = engine.remove_download(&remote_paused_id, false).await;
    engine
        .update_settings(|s| {
            s.proxy_mode = "off".into();
        })
        .unwrap();
    engine.quotas.clear_cooldown("mega", None);

    let recovered = wait_until(Duration::from_secs(10), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == dl_id && d.status == DownloadStatus::Completed)
    })
    .await;
    assert!(
        recovered,
        "item should auto-resume and complete once cooldown clears"
    );
    assert_eq!(fs::read(dl_dir.join("rate_limited.bin")).unwrap(), payload);

    engine.shutdown().await;
}

// ── Test 4: Legal Document Strict Allow-List ───────────────────────────────────────────────

#[test]
fn legal_doc_strict_allow_list_enforced() {
    let dir = tempdir().unwrap();
    let engine = make_test_engine(dir.path());

    let license = engine.get_legal_doc("LICENSE").unwrap();
    assert!(license.contains("GNU GENERAL PUBLIC LICENSE"));

    let notice = engine.get_legal_doc("NOTICE").unwrap();
    assert!(notice.contains("N3K0CH1") || notice.contains("AetherDL"));

    for forbidden in [
        "../Cargo.toml",
        "../../Cargo.toml",
        "/etc/passwd",
        "LICENSE.txt",
        "license",
        "",
        "src/lib.rs",
    ] {
        assert!(
            engine.get_legal_doc(forbidden).is_err(),
            "forbidden doc path must be rejected: {forbidden}"
        );
    }
}

// ── Test 5: Multi-Part Archive Concurrent Finish Barrier + Password Learning ───────────────

#[tokio::test]
async fn multipart_archive_concurrent_finish_barrier_and_password_learning() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    // A) Plain 2-part split ZIP (`bundle.zip.001` + `bundle.zip.002`)
    let plain_zip = build_zip_bytes("data/hello.txt", b"CONCURRENT-BARRIER-OK", None);
    let p_mid = plain_zip.len() / 2;

    // B) AES-256 encrypted 2-part split ZIP (`vault.zip.001` + `vault.zip.002`)
    let secret_pw = "aether-secret-42";
    let enc_zip = build_zip_bytes("secret/flag.txt", b"UNLOCKED-42", Some(secret_pw));
    let e_mid = enc_zip.len() / 2;

    // C) Second encrypted single ZIP (`vault2.zip`) using the same learned password
    let enc_zip2 = build_zip_bytes("bonus/ok.txt", b"LEARNED-REUSE-OK", Some(secret_pw));

    let mut routes = HashMap::new();
    routes.insert(
        "/bundle.zip.001".into(),
        MockRoute::File {
            data: Arc::new(plain_zip[..p_mid].to_vec()),
            content_type: "application/octet-stream".into(),
            etag: "\"b1\"".into(),
            delay_ms: 0,
        },
    );
    routes.insert(
        "/bundle.zip.002".into(),
        MockRoute::File {
            data: Arc::new(plain_zip[p_mid..].to_vec()),
            content_type: "application/octet-stream".into(),
            etag: "\"b2\"".into(),
            delay_ms: 0,
        },
    );
    routes.insert(
        "/vault.zip.001".into(),
        MockRoute::File {
            data: Arc::new(enc_zip[..e_mid].to_vec()),
            content_type: "application/octet-stream".into(),
            etag: "\"v1\"".into(),
            delay_ms: 0,
        },
    );
    routes.insert(
        "/vault.zip.002".into(),
        MockRoute::File {
            data: Arc::new(enc_zip[e_mid..].to_vec()),
            content_type: "application/octet-stream".into(),
            etag: "\"v2\"".into(),
            delay_ms: 0,
        },
    );
    routes.insert(
        "/vault2.zip".into(),
        MockRoute::File {
            data: Arc::new(enc_zip2),
            content_type: "application/zip".into(),
            etag: "\"v3\"".into(),
            delay_ms: 0,
        },
    );
    let port = start_mock_http_server(routes).await;

    let engine = make_test_engine(dir.path());
    engine
        .update_settings(|s| {
            s.auto_extract = true;
            s.max_concurrent = 4;
        })
        .unwrap();
    let mut rx = engine.subscribe();
    engine.start_background_tasks();

    // Part A: Concurrent finish of `bundle.zip.001` & `bundle.zip.002`
    let b1 = DownloadItem::new(
        format!("http://127.0.0.1:{port}/bundle.zip.001"),
        "bundle.zip.001".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    let b2 = DownloadItem::new(
        format!("http://127.0.0.1:{port}/bundle.zip.002"),
        "bundle.zip.002".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    let (b1_id, b2_id) = (b1.id.clone(), b2.id.clone());
    engine.enqueue_items(vec![b1, b2]).unwrap();

    let both_plain_done = wait_until(Duration::from_secs(15), || {
        let snap = engine.snapshot();
        let d1 = snap.downloads.iter().find(|d| d.id == b1_id);
        let d2 = snap.downloads.iter().find(|d| d.id == b2_id);
        matches!(
            (d1, d2),
            (Some(a), Some(b))
                if a.status == DownloadStatus::Completed
                    && b.status == DownloadStatus::Completed
        )
    })
    .await;
    assert!(both_plain_done, "both plain split volumes must complete");

    let extracted_hello = dl_dir.join("bundle").join("data").join("hello.txt");
    assert_eq!(
        fs::read_to_string(&extracted_hello).unwrap(),
        "CONCURRENT-BARRIER-OK"
    );
    assert_eq!(engine.extracting_set_count(), 0);
    // Both sibling download cards must reflect the extracted folder cleanly
    {
        let map = engine.downloads.read();
        assert!(!map.get(&b1_id).unwrap().extracted_dir.is_empty());
        assert!(!map.get(&b2_id).unwrap().extracted_dir.is_empty());
        assert!(map.get(&b1_id).unwrap().error.is_empty());
        assert!(map.get(&b2_id).unwrap().error.is_empty());
    }

    // Part B: Encrypted split archive `vault.zip.001` + `vault.zip.002` -> detection -> password learning
    let v1 = DownloadItem::new(
        format!("http://127.0.0.1:{port}/vault.zip.001"),
        "vault.zip.001".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    let v2 = DownloadItem::new(
        format!("http://127.0.0.1:{port}/vault.zip.002"),
        "vault.zip.002".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    let (v1_id, v2_id) = (v1.id.clone(), v2.id.clone());
    engine.enqueue_items(vec![v1, v2]).unwrap();

    let both_enc_done = wait_until(Duration::from_secs(15), || {
        let snap = engine.snapshot();
        let d1 = snap.downloads.iter().find(|d| d.id == v1_id);
        let d2 = snap.downloads.iter().find(|d| d.id == v2_id);
        matches!(
            (d1, d2),
            (Some(a), Some(b))
                if a.status == DownloadStatus::Completed
                    && b.status == DownloadStatus::Completed
        )
    })
    .await;
    assert!(
        both_enc_done,
        "encrypted split volumes must save cleanly on disk"
    );

    // Verify ArchivePasswordDetected event fired
    let mut saw_pw_event = false;
    while let Ok(ev) = rx.try_recv() {
        if let EngineEvent::ArchivePasswordDetected { download_id, .. } = ev
            && (download_id == v1_id || download_id == v2_id)
        {
            saw_pw_event = true;
        }
    }
    assert!(
        saw_pw_event,
        "expected ArchivePasswordDetected event for encrypted ZIP"
    );

    // Provide password with save_to_list = true -> extracts multi-part set & saves password
    let pw_out = engine.set_archive_password(&v1_id, secret_pw, true).await;
    assert!(pw_out.ok);
    assert!(pw_out.settings_updated);
    assert!(pw_out.extracting);

    let unlocked = wait_until(Duration::from_secs(15), || {
        let flag = dl_dir.join("vault").join("secret").join("flag.txt");
        let done_status = engine
            .downloads
            .read()
            .get(&v1_id)
            .map(|d| d.status == DownloadStatus::Completed && !d.extracted_dir.is_empty())
            .unwrap_or(false);
        flag.is_file() && done_status
    })
    .await;
    assert!(
        unlocked,
        "encrypted split archive did not extract after password supplied"
    );
    assert_eq!(
        fs::read_to_string(dl_dir.join("vault").join("secret").join("flag.txt")).unwrap(),
        "UNLOCKED-42"
    );
    assert!(
        engine
            .get_settings()
            .archive_passwords
            .contains(&secret_pw.to_string())
    );
    assert!(
        engine
            .db
            .load_settings()
            .unwrap()
            .archive_passwords
            .contains(&secret_pw.to_string())
    );

    // Part C: Subsequent encrypted archive `vault2.zip` auto-extracts immediately using learned password!
    let v3 = DownloadItem::new(
        format!("http://127.0.0.1:{port}/vault2.zip"),
        "vault2.zip".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    let v3_id = v3.id.clone();
    engine.enqueue_items(vec![v3]).unwrap();

    let v3_extracted = wait_until(Duration::from_secs(15), || {
        engine
            .downloads
            .read()
            .get(&v3_id)
            .map(|d| d.status == DownloadStatus::Completed && !d.extracted_dir.is_empty())
            .unwrap_or(false)
    })
    .await;
    assert!(
        v3_extracted,
        "vault2.zip should auto-extract using saved learned password"
    );
    assert_eq!(
        fs::read_to_string(dl_dir.join("vault2").join("bonus").join("ok.txt")).unwrap(),
        "LEARNED-REUSE-OK"
    );

    engine.shutdown().await;
}

// ── Test 6: Seeding Slot Exemption, Priority Ordering & Settings Propagation ───────────────

#[tokio::test]
async fn seeding_excluded_from_max_concurrent_and_priority_ordering() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    let payload = b"SEEDING-DOES-NOT-BLOCK-HTTP".to_vec();
    let mut routes = HashMap::new();
    routes.insert(
        "/fast.bin".into(),
        MockRoute::File {
            data: Arc::new(payload.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"fast\"".into(),
            delay_ms: 0,
        },
    );
    let port = start_mock_http_server(routes).await;

    let engine = make_test_engine(dir.path());
    engine
        .update_settings(|s| {
            s.max_concurrent = 1;
            s.speed_limit_kbps = 2048;
        })
        .unwrap();
    assert_eq!(engine.limiter.limit_kbps(), 2048);

    // Insert a Seeding torrent item consuming 0 download slots
    let mut seed_item = DownloadItem::new(
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567".into(),
        "linux.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    seed_item.engine = "torrent".into();
    seed_item.status = DownloadStatus::Seeding;
    let seed_id = seed_item.id.clone();
    engine.downloads.write().insert(seed_id.clone(), seed_item);

    // Queue an HTTP download even though `max_concurrent == 1` and 1 item is `Seeding`
    let http_item = DownloadItem::new(
        format!("http://127.0.0.1:{port}/fast.bin"),
        "fast.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    let http_id = http_item.id.clone();

    engine.start_background_tasks();
    engine.enqueue_items(vec![http_item]).unwrap();

    // `move_to_top` elevates priority above seeding item
    assert!(engine.move_to_top(&http_id));
    assert_eq!(engine.snapshot().downloads[0].id, http_id);

    let done = wait_until(Duration::from_secs(10), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == http_id && d.status == DownloadStatus::Completed)
    })
    .await;
    assert!(
        done,
        "Seeding item must NOT consume max_concurrent download slot"
    );
    assert_eq!(fs::read(dl_dir.join("fast.bin")).unwrap(), payload);

    engine.shutdown().await;
}

// ── Test 7: Grabber Batch Start, Data-URI Download, Pause/Resume/Redownload/Clear ──────────

#[tokio::test]
async fn grabber_batch_start_data_uri_redownload_and_clear_completed() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    let engine = make_test_engine(dir.path());
    engine.start_background_tasks();

    // Stage two data: URI items across two packages via Grabber
    let accepted = engine.grab_links_from_text(
        "data:text/plain;base64,QWV0aGVyREwtMQ==\ndata:text/plain;base64,QWV0aGVyREwtMg==",
        Some(false),
    );
    assert_eq!(accepted, 2);
    let ready = wait_until(Duration::from_secs(5), || {
        let s = engine.grabber_snapshot();
        s.analyzing_count == 0 && s.items.len() == 2
    })
    .await;
    assert!(ready);

    // Rename & organize packages (match by payload URL since concurrent grabber probes can finish in either order)
    let snap_items = engine.grabber_snapshot().items;
    let id1 = snap_items
        .iter()
        .find(|g| g.url.contains("QWV0aGVyREwtMQ=="))
        .expect("first data URI item")
        .id
        .clone();
    let id2 = snap_items
        .iter()
        .find(|g| g.url.contains("QWV0aGVyREwtMg=="))
        .expect("second data URI item")
        .id
        .clone();
    engine.grabber_rename(&id1, "first.txt");
    engine.grabber_rename(&id2, "second.txt");
    {
        let mut g = engine.grabbed.write();
        for item in g.iter_mut() {
            item.package_name = if item.id == id1 {
                "PkgA".into()
            } else {
                "PkgB".into()
            };
        }
    }
    engine.grabber_set_package_dir("PkgA", &dl_dir.to_string_lossy());
    engine.grabber_set_all_dir(&dl_dir.to_string_lossy());
    engine.grabber_toggle_all(false);
    engine.grabber_toggle_package_select("PkgA", true);
    assert_eq!(engine.grabber_start_selected().unwrap(), 1);
    assert_eq!(engine.grabber_snapshot().items.len(), 1);
    assert_eq!(engine.grabber_start_package("PkgB").unwrap(), 1);
    assert!(engine.grabber_snapshot().items.is_empty());

    let both_done = wait_until(Duration::from_secs(5), || {
        let snap = engine.snapshot();
        snap.downloads.len() == 2
            && snap
                .downloads
                .iter()
                .all(|d| d.status == DownloadStatus::Completed)
    })
    .await;
    assert!(both_done, "both data: URI downloads should complete");
    assert_eq!(
        fs::read_to_string(dl_dir.join("first.txt")).unwrap(),
        "AetherDL-1"
    );
    assert_eq!(
        fs::read_to_string(dl_dir.join("second.txt")).unwrap(),
        "AetherDL-2"
    );

    // Redownload item 1 -> completes again cleanly
    let d1_id = engine
        .snapshot()
        .downloads
        .iter()
        .find(|d| d.filename == "first.txt")
        .unwrap()
        .id
        .clone();
    assert!(engine.redownload_item(&d1_id).await);
    let redone = wait_until(Duration::from_secs(5), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == d1_id && d.status == DownloadStatus::Completed)
    })
    .await;
    assert!(redone);

    // Clear completed removes all completed items from memory & SQLite
    let cleared = engine.clear_completed().unwrap();
    assert_eq!(cleared, 2);
    assert!(engine.snapshot().downloads.is_empty());
    assert!(engine.db.load_downloads().unwrap().is_empty());

    engine.shutdown().await;
}

// ── Test 8: Proxy CRUD, Real HTTP Proxy Probe via wreq, Engines & Update Check ─────────────

#[tokio::test]
async fn proxy_crud_wreq_probe_engines_and_update_check() {
    let dir = tempdir().unwrap();
    let engine = make_test_engine(dir.path());

    // Local mock HTTP proxy that answers any GET with a JSON IP response
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = proxy_listener.accept().await {
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut sock);
                let mut line = String::new();
                let _ = reader.read_line(&mut line).await;
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).await.unwrap_or(0) == 0 || h == "\r\n" || h == "\n"
                    {
                        break;
                    }
                }
                drop(reader);
                let body = r#"{"ip":"203.0.113.77"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Local mock GitHub Releases endpoint
    let gh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gh_port = gh_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = gh_listener.accept().await {
            let mut reader = BufReader::new(&mut sock);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            drop(reader);
            let body = r#"{"tag_name":"v99.4.0","html_url":"https://github.com/N3K0CH1/AetherDL/releases/tag/v99.4.0"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    // Add proxy & test via wreq against our mock HTTP forward proxy
    let added = engine
        .add_proxies_from_text(&format!("http://127.0.0.1:{proxy_port} #Local Mock Proxy"))
        .unwrap();
    assert_eq!(added.len(), 1);
    let pid = added[0].id.clone();

    let test_res = engine
        .test_single_proxy_with_probe(&pid, Some("http://ip-probe.example/ip"))
        .await;
    assert!(test_res.ok, "expected proxy probe ok, got: {:?}", test_res);
    assert_eq!(test_res.ip, "203.0.113.77");
    assert!(test_res.latency_ms.is_some());

    // Preset, toggle, remove, clear
    let preset = engine.add_proxy_preset("tor_local").unwrap();
    assert!(preset.is_some());
    engine.toggle_proxy(&pid, false).unwrap();
    assert!(
        !engine
            .proxies
            .get_ui_list()
            .iter()
            .find(|p| p.id == pid)
            .unwrap()
            .enabled
    );
    engine.remove_proxy(&pid).unwrap();
    engine.clear_all_proxies().unwrap();
    assert!(engine.proxies.list_entries().is_empty());

    // Engine inventory includes native HTTP & librqbit
    let engines = engine.get_engines();
    assert!(engines.iter().any(|e| e.id == "http_wreq" && e.available));
    assert!(engines.iter().any(|e| e.id == "native" && e.available));

    // Update checker against local mock release endpoint
    let report = engine
        .check_updates_with_url(Some(&format!("http://127.0.0.1:{gh_port}/releases/latest")))
        .await;
    assert!(report.app_update_available);
    assert_eq!(report.latest_app_version, "99.4.0");

    engine.shutdown().await;
}

// ── Test 9: Finding 1 — `stop_seeding()` Strictly Restricted to Seeding Torrents ───────────

#[tokio::test]
async fn stop_seeding_restricted_to_seeding_and_cleaned_on_remove_and_clear() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = make_test_engine(dir.path());

    // Torrent in Downloading, Queued, Paused, Failed, Completed MUST all reject stop_seeding()
    for (idx, status) in [
        DownloadStatus::Downloading,
        DownloadStatus::Queued,
        DownloadStatus::Paused,
        DownloadStatus::Failed,
        DownloadStatus::Completed,
    ]
    .into_iter()
    .enumerate()
    {
        let mut t = DownloadItem::new(
            format!("magnet:?xt=urn:btih:{:040x}", idx + 1),
            format!("t{idx}.iso"),
            dl_dir.to_string_lossy().into_owned(),
        );
        t.engine = "torrent".into();
        t.status = status;
        let tid = t.id.clone();
        engine.downloads.write().insert(tid.clone(), t);

        assert!(
            !engine.stop_seeding(&tid),
            "stop_seeding MUST reject torrent in status {:?}",
            status
        );
        assert!(
            !engine.has_stop_seed_flag(&tid),
            "stop_seed_flags MUST remain clean when stop_seeding rejects"
        );
    }

    // Non-torrent item even in Seeding must reject stop_seeding()
    let mut http_seed = DownloadItem::new(
        "https://example.com/file.bin".into(),
        "file.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    http_seed.engine = "http".into();
    http_seed.status = DownloadStatus::Seeding;
    let http_id = http_seed.id.clone();
    engine.downloads.write().insert(http_id.clone(), http_seed);
    assert!(!engine.stop_seeding(&http_id));

    // Torrent strictly in Seeding MUST succeed
    let mut seeding_t = DownloadItem::new(
        "magnet:?xt=urn:btih:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        "seeding.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    seeding_t.engine = "torrent".into();
    seeding_t.status = DownloadStatus::Seeding;
    let sid = seeding_t.id.clone();
    engine.downloads.write().insert(sid.clone(), seeding_t);

    assert!(engine.stop_seeding(&sid));
    assert!(engine.has_stop_seed_flag(&sid));

    // Removing the seeding torrent clears its flag
    assert!(engine.remove_download(&sid, false).await);
    assert!(!engine.has_stop_seed_flag(&sid));

    // Also verify clear_completed() clears any stale stop_seed_flags entry left from a seeding->completed torrent
    let mut stale_t = DownloadItem::new(
        "magnet:?xt=urn:btih:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        "stale-seeding.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    stale_t.engine = "torrent".into();
    stale_t.status = DownloadStatus::Seeding;
    let completed_id = stale_t.id.clone();
    engine
        .downloads
        .write()
        .insert(completed_id.clone(), stale_t);
    assert!(engine.stop_seeding(&completed_id));
    assert!(engine.has_stop_seed_flag(&completed_id));
    engine
        .downloads
        .write()
        .get_mut(&completed_id)
        .unwrap()
        .status = DownloadStatus::Completed;
    assert!(engine.clear_completed().unwrap() >= 1);
    assert!(!engine.has_stop_seed_flag(&completed_id));

    engine.shutdown().await;
}

// ── Test 10: Finding 2 — `force_start_download()` Guards & Rapid Pause/Resume Integrity ────

#[tokio::test]
async fn force_start_guards_and_rapid_pause_resume_preserves_file_integrity() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    // 1.5 MiB deterministic payload with chunk delay so rapid Pause->Resume overlaps live I/O
    let mut payload = vec![0u8; 1_550_000];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(17) ^ (i >> 5)) & 0xFF) as u8;
    }
    let expected_sha = hex::encode(Sha256::digest(&payload));

    let mut routes = HashMap::new();
    routes.insert(
        "/rapid.bin".into(),
        MockRoute::File {
            data: Arc::new(payload.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"rapid-v1\"".into(),
            delay_ms: 250,
        },
    );
    let port = start_mock_http_server(routes).await;

    let engine = make_test_engine(dir.path());

    // Guard check: force_start_download rejects Seeding, Completed, Extracting
    for (idx, st) in [
        DownloadStatus::Seeding,
        DownloadStatus::Completed,
        DownloadStatus::Extracting,
    ]
    .into_iter()
    .enumerate()
    {
        let mut d = DownloadItem::new(
            format!("https://example.com/g{idx}.bin"),
            format!("g{idx}.bin"),
            dl_dir.to_string_lossy().into_owned(),
        );
        d.status = st;
        let id = d.id.clone();
        engine.downloads.write().insert(id.clone(), d);
        assert!(
            !engine.force_start_download(&id),
            "force_start_download MUST reject status {:?}",
            st
        );
    }

    engine.start_background_tasks();

    let mut item = DownloadItem::new(
        format!("http://127.0.0.1:{port}/rapid.bin"),
        "rapid.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.total_bytes = payload.len() as u64;
    item.supports_range = true;
    let dl_id = item.id.clone();
    engine.enqueue_items(vec![item]).unwrap();

    // Rapid Pause -> Resume -> Pause -> ForceStart cycles while worker is actively running
    let mut cycles_executed = 0usize;
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        if engine.downloads.read().get(&dl_id).map(|d| d.status) == Some(DownloadStatus::Completed)
        {
            break;
        }
        engine.pause_download(&dl_id);
        engine.resume_download(&dl_id);
        engine.pause_download(&dl_id);
        assert!(engine.force_start_download(&dl_id));
        cycles_executed += 1;
    }
    assert!(
        cycles_executed >= 2,
        "expected at least 2 overlapping Pause->Resume cycles while downloading"
    );

    let done = wait_until(Duration::from_secs(15), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == dl_id && d.status == DownloadStatus::Completed)
    })
    .await;
    assert!(
        done,
        "download did not complete after rapid Pause->Resume cycles"
    );

    let actual_sha = engine.compute_sha256(&dl_id).await.unwrap();
    assert_eq!(
        actual_sha, expected_sha,
        "rapid Pause->Resume MUST NOT corrupt .aetherpart or final file bytes"
    );

    // Guard check: force_start_download rejects when shutting_down
    engine.shutdown().await;
    let mut after_sd = DownloadItem::new(
        "https://example.com/after.bin".into(),
        "after.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    after_sd.status = DownloadStatus::Paused;
    let sd_id = after_sd.id.clone();
    engine.downloads.write().insert(sd_id.clone(), after_sd);
    assert!(!engine.force_start_download(&sd_id));
}

// ── Test 11: Finding 3 & 11 — `remove_download` Cancels/Awaits Extraction & Suppresses Toasts ─

#[tokio::test]
async fn remove_download_cancels_and_awaits_extraction_and_suppresses_stale_toasts() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    // Build an AES-256 encrypted ZIP with ~4 MiB of payload so extraction takes noticeable work
    let secret_pw = "cancel-extract-pw-99";
    let big_inner: Vec<u8> = (0usize..(4 * 1024 * 1024))
        .map(|i| ((i.wrapping_mul(13) ^ (i >> 3)) & 0xFF) as u8)
        .collect();
    let enc_zip = build_zip_bytes("payload/data.bin", &big_inner, Some(secret_pw));
    let zip_path = dl_dir.join("big_secret.zip");
    fs::write(&zip_path, &enc_zip).unwrap();

    let engine = make_test_engine(dir.path());
    let mut item = DownloadItem::new(
        "https://example.com/big_secret.zip".into(),
        "big_secret.zip".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.status = DownloadStatus::Completed;
    item.password_protected = true;
    item.total_bytes = enc_zip.len() as u64;
    item.downloaded_bytes = enc_zip.len() as u64;
    let dl_id = item.id.clone();
    engine.db.upsert_download(&item, true).unwrap();
    engine.downloads.write().insert(dl_id.clone(), item);

    let mut imp_rx = engine.subscribe_imperative();

    // Start manual extraction via set_archive_password
    let outcome = engine.set_archive_password(&dl_id, secret_pw, false).await;
    assert!(outcome.ok);
    assert!(outcome.extracting);

    // Immediately remove download with delete_file = true while extraction is running
    assert!(engine.remove_download(&dl_id, true).await);

    // Target archive must be deleted and extracting_sets must be empty after awaited exit
    assert!(
        !zip_path.exists(),
        "target archive must be deleted after awaiting extraction"
    );
    assert_eq!(engine.extracting_set_count(), 0);

    // Give a brief window and verify NO stale extraction success/error toast leaked out
    tokio::time::sleep(Duration::from_millis(120)).await;
    while let Ok(ev) = imp_rx.try_recv() {
        if let EngineEvent::Toast { title, .. } = ev {
            panic!("stale toast emitted for removed download: {title}");
        }
    }

    engine.shutdown().await;
}

// ── Test 12: Finding 5 — `test_debrid()` Enforces `always_proxy` Fail-Closed ───────────────

#[tokio::test]
async fn test_debrid_enforces_always_proxy_fail_closed_and_redacts_key() {
    let dir = tempdir().unwrap();
    let engine = make_test_engine(dir.path());
    let secret_key = "RD_SUPER_SECRET_API_KEY_987654";

    engine
        .update_settings(|s| {
            s.proxy_mode = "always_proxy".into();
            s.proxy_bypass_debrid = false;
            s.debrid_provider = "realdebrid".into();
            s.debrid_api_key = secret_key.into();
        })
        .unwrap();

    let started = Instant::now();
    let status = engine.test_debrid().await;
    assert!(
        !status.ok,
        "test_debrid MUST fail closed under always_proxy with 0 healthy proxies"
    );
    assert!(
        status.message.to_ascii_lowercase().contains("proxy"),
        "expected fail-closed proxy message, got: {}",
        status.message
    );
    assert!(
        !status.message.contains(secret_key),
        "debrid API key must never leak in error message"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "fail-closed must return immediately without attempting a network connection"
    );

    engine.shutdown().await;
}

// ── Test 13: Finding 6 — Fingerprint Updates Cooldowns, Route/Seeding & Sparkline Decay ────

#[tokio::test]
async fn ui_fingerprint_updates_route_seeding_cooldown_ticks_and_sparkline_decay() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = make_test_engine(dir.path());

    // Insert a seeding torrent item
    let mut item = DownloadItem::new(
        "magnet:?xt=urn:btih:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        "seed.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.engine = "torrent".into();
    item.status = DownloadStatus::Seeding;
    item.route_id = "direct".into();
    let dl_id = item.id.clone();
    engine.downloads.write().insert(dl_id.clone(), item);

    let mut rx = engine.subscribe();
    engine.start_background_tasks();

    // Drain initial startup snapshot
    let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;

    // 1. Mutate ONLY route_id / upload_bps / seeders / peers -> ticker MUST emit updated snapshot
    {
        let mut map = engine.downloads.write();
        let it = map.get_mut(&dl_id).unwrap();
        it.route_id = "proxy-42".into();
        it.upload_bps = 123_456.0;
        it.seeders = 12;
        it.peers = 5;
    }
    let saw_seeding_update = wait_until(Duration::from_secs(3), || {
        while let Ok(ev) = rx.try_recv() {
            if let EngineEvent::DownloadsUpdated(snap) = ev
                && let Some(d) = snap.downloads.iter().find(|d| d.id == dl_id)
                && d.route_id == "proxy-42"
                && d.seeders == 12
                && d.peers == 5
                && d.upload_bps >= 123_000.0
            {
                return true;
            }
        }
        false
    })
    .await;
    assert!(
        saw_seeding_update,
        "route_id / upload_bps / seeders / peers updates must bypass stale fingerprint dedup"
    );

    // 2. Remove active download, inject non-zero speed_history -> ticker MUST decay sparkline!
    assert!(engine.remove_download(&dl_id, false).await);
    {
        let mut hist = engine.speed_history.lock();
        hist.clear();
        for _ in 0..58 {
            hist.push_back(0.0);
        }
        hist.push_back(50_000.0);
        hist.push_back(25_000.0);
    }
    while rx.try_recv().is_ok() {}
    let saw_decay = wait_until(Duration::from_secs(3), || {
        while let Ok(ev) = rx.try_recv() {
            if let EngineEvent::DownloadsUpdated(snap) = ev
                && snap.speed_history.last().copied().unwrap_or(1.0) == 0.0
                && snap.speed_history.iter().any(|&v| v > 0.0)
            {
                return true;
            }
        }
        false
    })
    .await;
    assert!(
        saw_decay,
        "telemetry ticker must keep emitting while speed_history decays to 0 after idle"
    );

    // 3. Active quota cooldown with 0 downloads MUST emit fresh snapshots as seconds tick down
    engine
        .quotas
        .set_cooldown("mega", 45.0, "Quota limit", true, "direct");
    while rx.try_recv().is_ok() {}
    let mut cooldown_emits = 0usize;
    let deadline = Instant::now() + Duration::from_millis(2300);
    while Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::DownloadsUpdated(snap))) =
            tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
            && snap.quotas.active_route_cooldowns > 0
        {
            cooldown_emits += 1;
            if cooldown_emits >= 2 {
                break;
            }
        }
    }
    assert!(
        cooldown_emits >= 2,
        "active quota cooldown countdown must emit ticking snapshots (got {cooldown_emits})"
    );

    engine.shutdown().await;
}

// ── Test 14: Finding 7 — Lossless `subscribe_imperative()`, Resync APIs & Grabber Coalescing ─

#[tokio::test]
async fn subscribe_imperative_lossless_under_lag_resync_apis_and_grabber_coalescing() {
    let dir = tempdir().unwrap();
    let engine = make_test_engine(dir.path());

    // Public resync snapshot APIs
    let (proxies, summary) = engine.proxies_snapshot();
    assert!(proxies.is_empty());
    assert_eq!(summary.total_proxies, 0);
    let cap = engine.capture_status();
    assert!(!cap.active);

    let mut bcast_rx = engine.subscribe();
    let mut imp_rx = engine.subscribe_imperative();

    // Flood the 512-slot broadcast channel with 700 grabber updates while interleaving imperative events
    for i in 0..700 {
        if i == 10 {
            engine.grabber_clear(); // emits GrabberUpdated
            let _ = engine
                .open_capture_for_url("file:///etc/passwd", None, None)
                .await;
            // Trigger real Toast via always_proxy capture fail-closed
            engine
                .update_settings(|s| s.proxy_mode = "always_proxy".into())
                .unwrap();
            let _ = engine
                .open_capture_for_url("https://example.com/a", None, None)
                .await;
            engine
                .update_settings(|s| s.proxy_mode = "off".into())
                .unwrap();
        }
        engine.grabber_toggle_all(false); // emits GrabberUpdated on broadcast channel
    }

    // Broadcast channel MUST report Lagged
    let mut saw_lagged = false;
    loop {
        match bcast_rx.try_recv() {
            Ok(_) => {}
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                saw_lagged = true;
                break;
            }
            Err(_) => break,
        }
    }
    assert!(
        saw_lagged,
        "expected broadcast channel to lag under 700-event flood"
    );

    // Imperative channel MUST have received the Toast without any drop!
    let mut saw_toast = false;
    while let Ok(ev) = imp_rx.try_recv() {
        if matches!(ev, EngineEvent::Toast { .. }) {
            saw_toast = true;
        }
    }
    assert!(
        saw_toast,
        "subscribe_imperative() MUST deliver Toast losslessly even when broadcast lags"
    );

    // Bulk grabber paste (36 local mock URLs) coalesces GrabberUpdated emissions cleanly
    let mut routes = HashMap::new();
    let mut links = Vec::new();
    let port = {
        for i in 0..36 {
            routes.insert(
                format!("/bulk_{i:02}.bin"),
                MockRoute::File {
                    data: Arc::new(vec![1u8; 256]),
                    content_type: "application/octet-stream".into(),
                    etag: format!("\"b{i}\""),
                    delay_ms: 0,
                },
            );
        }
        start_mock_http_server(routes).await
    };
    for i in 0..36 {
        links.push(format!("http://127.0.0.1:{port}/bulk_{i:02}.bin"));
    }

    let mut grab_rx = engine.subscribe();
    let accepted = engine.grab_links_from_text(&links.join("\n"), Some(false));
    assert_eq!(accepted, 36);

    let all_ready = wait_until(Duration::from_secs(10), || {
        let s = engine.grabber_snapshot();
        s.analyzing_count == 0 && s.items.len() == 36
    })
    .await;
    assert!(
        all_ready,
        "all 36 bulk links must resolve via bounded worker queue"
    );

    let mut grab_events = 0usize;
    while let Ok(ev) = grab_rx.try_recv() {
        if matches!(ev, EngineEvent::GrabberUpdated(_)) {
            grab_events += 1;
        }
    }
    assert!(
        grab_events > 0 && grab_events < 30,
        "expected coalesced GrabberUpdated count (< 30 for 36 links), got {grab_events}"
    );

    engine.shutdown().await;
}

// ── Test 15: Finding 8 — `grabber_snapshot()` Sanitizes Headers, `torrent-b64://` & Secrets ──

#[tokio::test]
async fn grabber_snapshot_sanitizes_headers_torrent_b64_and_redacts_secrets() {
    let dir = tempdir().unwrap();
    let engine = make_test_engine(dir.path());
    engine
        .update_settings(|s| {
            s.debrid_provider = "realdebrid".into();
            s.debrid_api_key = "DEBRID_SECRET_TOKEN_XYZ".into();
        })
        .unwrap();

    // Stage a torrent via import_file_bytes (stores torrent-b64:// internally)
    let imp = engine.import_file_bytes("clean.torrent", &build_sample_torrent_bytes());
    assert_eq!(imp.accepted_urls, 1);

    // Stage an item with sensitive headers and secret-bearing error
    {
        let mut g = GrabbedItem::error(
            "https://example.com/fail".into(),
            "Auth failed via http://bob:MYPROXYPASS@10.0.0.2:8080 key=DEBRID_SECRET_TOKEN_XYZ"
                .into(),
            false,
        );
        g.extra_headers
            .insert("Cookie".into(), "session=SUPER_COOKIE".into());
        g.extra_headers
            .insert("Authorization".into(), "Bearer SECRET_JWT".into());
        engine.grabbed.write().push(g);
    }

    let snap = engine.grabber_snapshot();
    assert_eq!(snap.items.len(), 2);

    let tor_ui = snap.items.iter().find(|i| i.engine == "torrent").unwrap();
    assert!(
        tor_ui.resolved_url.is_empty(),
        "torrent-b64:// blob MUST be stripped from grabber_snapshot()"
    );
    // Underlying internal item still retains torrent-b64:// so starting it works!
    assert!(
        engine
            .grabbed
            .read()
            .iter()
            .find(|i| i.engine == "torrent")
            .unwrap()
            .resolved_url
            .starts_with("torrent-b64://")
    );

    let err_ui = snap.items.iter().find(|i| i.status == "error").unwrap();
    assert!(
        err_ui.extra_headers.is_empty(),
        "extra_headers MUST be stripped from grabber_snapshot()"
    );
    assert!(!err_ui.error.contains("MYPROXYPASS"));
    assert!(!err_ui.error.contains("DEBRID_SECRET_TOKEN_XYZ"));

    engine.shutdown().await;
}

// ── Test 16: Finding 9 — `clear_all_proxies` Clears Cooldowns/Emits & `shutdown()` Guards ──

#[tokio::test]
async fn clear_all_proxies_clears_route_cooldowns_emits_and_shutdown_guards_entry_points() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = make_test_engine(dir.path());

    let added = engine
        .add_proxies_from_text("http://127.0.0.1:18888 #Temp Proxy")
        .unwrap();
    let pid = added[0].id.clone();

    // Set a cooldown on the proxy route
    engine
        .quotas
        .set_cooldown("mega", 120.0, "Proxy route limited", true, &pid);
    assert!(engine.quotas.is_route_cooling("mega", &pid).is_some());

    let mut rx = engine.subscribe();
    engine.clear_all_proxies().unwrap();

    assert!(engine.proxies.list_entries().is_empty());
    assert!(
        engine.quotas.is_route_cooling("mega", &pid).is_none(),
        "clear_all_proxies MUST clear proxy route cooldowns"
    );

    let mut saw_proxies = false;
    let mut saw_downloads_quotas = false;
    while let Ok(ev) = rx.try_recv() {
        match ev {
            EngineEvent::ProxiesUpdated { proxies, .. } if proxies.is_empty() => {
                saw_proxies = true;
            }
            EngineEvent::DownloadsUpdated(snap) if snap.quotas.active_route_cooldowns == 0 => {
                saw_downloads_quotas = true;
            }
            _ => {}
        }
    }
    assert!(saw_proxies, "clear_all_proxies must emit ProxiesUpdated");
    assert!(
        saw_downloads_quotas,
        "clear_all_proxies must emit DownloadsUpdated with updated QuotaSnapshot"
    );

    // Test shutdown guards across all entry points
    engine.shutdown().await;

    let item = DownloadItem::new(
        "https://example.com/post-shutdown.bin".into(),
        "post-shutdown.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    let item_id = item.id.clone();
    assert!(engine.enqueue_items(vec![item]).is_err());
    assert_eq!(
        engine.grab_links_from_text("https://example.com/a.bin", None),
        0
    );
    assert_eq!(
        engine
            .import_file_bytes("a.txt", b"https://example.com/a.bin")
            .accepted_urls,
        0
    );
    assert!(!engine.resume_download(&item_id));
    assert!(!engine.force_start_download(&item_id));
    assert_eq!(engine.start_all(), 0);
    assert!(!engine.redownload_item(&item_id).await);
    assert!(
        !engine
            .open_capture_for_url("https://example.com/a", None, None)
            .await
            .opened
    );
    assert!(!engine.set_archive_password(&item_id, "pw", false).await.ok);
}

// ── Test 17: Pass-2 Finding 1 — Filename Collision Never Unlinks Other `.aetherpart` ───────

#[tokio::test]
async fn colliding_filename_never_unlinks_other_aetherpart_and_sole_owner_orphan_still_cleans() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    let payload_shared = b"NEW-DOWNLOAD-UNIQUE-PAYLOAD-1234567890".to_vec();
    let payload_orphan = vec![0x5Au8; 64 * 1024];

    let mut routes = HashMap::new();
    routes.insert(
        "/shared.bin".into(),
        MockRoute::File {
            data: Arc::new(payload_shared.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"shared-v1\"".into(),
            delay_ms: 0,
        },
    );
    routes.insert(
        "/orphan.bin".into(),
        MockRoute::File {
            data: Arc::new(payload_orphan.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"orphan-v1\"".into(),
            delay_ms: 0,
        },
    );
    let port = start_mock_http_server(routes).await;

    let engine = make_test_engine(dir.path());

    // 1. Runtime collision defense-in-depth in `execute_http_hop`:
    //    `dl_owner` is Paused owning `shared.bin` with live/paused partial bytes in `shared.bin.aetherpart`.
    //    `dl_reserved` is another tracked download owning `shared (1).bin` (no file on disk yet!).
    //    `dl_collider` is inserted directly (simulating post-enqueue rename/resolve) ALSO named `shared.bin`
    //    with `downloaded_bytes = 0` and empty `chunks`.
    let sentinel_part = dl_dir.join("shared.bin.aetherpart");
    let sentinel_bytes = b"DO-NOT-UNLINK-ANOTHER-DOWNLOADS-AETHERPART!";
    fs::write(&sentinel_part, sentinel_bytes).unwrap();

    let mut dl_owner = DownloadItem::new(
        "https://example.com/owner/shared.bin".into(),
        "shared.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    dl_owner.status = DownloadStatus::Paused;
    dl_owner.downloaded_bytes = sentinel_bytes.len() as u64;
    dl_owner.total_bytes = 4096;
    let owner_id = dl_owner.id.clone();
    engine.db.upsert_download(&dl_owner, true).unwrap();
    engine.downloads.write().insert(owner_id.clone(), dl_owner);

    let mut dl_reserved = DownloadItem::new(
        "https://example.com/other/shared.bin".into(),
        "shared (1).bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    dl_reserved.status = DownloadStatus::Paused;
    let reserved_id = dl_reserved.id.clone();
    engine.db.upsert_download(&dl_reserved, true).unwrap();
    engine
        .downloads
        .write()
        .insert(reserved_id.clone(), dl_reserved);

    // Insert `dl_collider` directly into `downloads` bypassing `enqueue_items` to test
    // `execute_http_hop`'s runtime guard directly!
    let mut dl_collider = DownloadItem::new(
        format!("http://127.0.0.1:{port}/shared.bin"),
        "shared.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    dl_collider.status = DownloadStatus::Paused;
    dl_collider.total_bytes = payload_shared.len() as u64;
    let collider_id = dl_collider.id.clone();
    engine.db.upsert_download(&dl_collider, true).unwrap();
    engine
        .downloads
        .write()
        .insert(collider_id.clone(), dl_collider);

    assert!(engine.force_start_download(&collider_id));

    let collider_done = wait_until(Duration::from_secs(10), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == collider_id && d.status == DownloadStatus::Completed)
    })
    .await;
    assert!(
        collider_done,
        "colliding download should complete under unique filename"
    );

    // `dl_owner`'s `.aetherpart` MUST remain completely intact!
    assert!(
        sentinel_part.is_file(),
        "another download's .aetherpart MUST NEVER be unlinked on filename collision"
    );
    assert_eq!(fs::read(&sentinel_part).unwrap(), sentinel_bytes);

    // `dl_collider` MUST have skipped both `shared.bin` (owned by dl_owner) AND `shared (1).bin`
    // (owned by dl_reserved), saved as `shared (2).bin`, and persisted the updated filename in SQLite!
    {
        let map = engine.downloads.read();
        assert_eq!(map.get(&collider_id).unwrap().filename, "shared (2).bin");
    }
    let db_rows = engine.db.load_downloads().unwrap();
    let db_collider = db_rows.iter().find(|d| d.id == collider_id).unwrap();
    assert_eq!(db_collider.filename, "shared (2).bin");
    assert_eq!(
        fs::read(dl_dir.join("shared (2).bin")).unwrap(),
        payload_shared
    );

    // 2. Sole-owner orphaned preallocated `.aetherpart` guard STILL runs cleanly:
    //    Write an all-zero preallocated `orphan.bin.aetherpart` with no other download owning `orphan.bin`.
    let orphan_part = dl_dir.join("orphan.bin.aetherpart");
    fs::write(&orphan_part, vec![0u8; payload_orphan.len()]).unwrap();

    let mut dl_orphan = DownloadItem::new(
        format!("http://127.0.0.1:{port}/orphan.bin"),
        "orphan.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    dl_orphan.total_bytes = payload_orphan.len() as u64;
    dl_orphan.downloaded_bytes = 0;
    let orphan_id = dl_orphan.id.clone();
    engine.enqueue_items(vec![dl_orphan]).unwrap();

    let orphan_done = wait_until(Duration::from_secs(10), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == orphan_id && d.status == DownloadStatus::Completed)
    })
    .await;
    assert!(orphan_done, "sole-owner orphan download should complete");
    assert_eq!(
        fs::read(dl_dir.join("orphan.bin")).unwrap(),
        payload_orphan,
        "sole-owner orphaned all-zero .aetherpart must be unlinked so real bytes are downloaded"
    );

    engine.shutdown().await;
}

// ── Test 18: Pass-2 Finding 4 — `"webkit"` Browser Stream Resume / Retry / Re-Download ─────

#[tokio::test]
async fn webkit_browser_stream_resume_retries_http_or_returns_browser_recapture_error() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    let ok_payload = b"RESUMED-WEBKIT-BINARY-PAYLOAD-OK".to_vec();
    let mut routes = HashMap::new();
    routes.insert(
        "/webkit_ok.bin".into(),
        MockRoute::File {
            data: Arc::new(ok_payload.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"wk-ok\"".into(),
            delay_ms: 0,
        },
    );
    routes.insert(
        "/webkit_expired_403.bin".into(),
        MockRoute::Status {
            code: 403,
            content_type: "text/plain".into(),
            body: "Signed URL expired".into(),
        },
    );
    routes.insert(
        "/webkit_html_gate.bin".into(),
        MockRoute::Status {
            code: 200,
            content_type: "text/html; charset=utf-8".into(),
            body: "<html><body><h1>Just a moment...</h1></body></html>".into(),
        },
    );
    let port = start_mock_http_server(routes).await;

    let engine = make_test_engine(dir.path());
    engine.start_background_tasks();

    // Case 1: `"webkit"` item with a live HTTP `resolved_url` completes cleanly via native HTTP!
    let mut wk_ok = DownloadItem::new(
        format!("http://127.0.0.1:{port}/page/1"),
        "webkit_ok.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    wk_ok.engine = "webkit".into();
    wk_ok.quality_label = "Browser Stream".into();
    wk_ok.resolved_url = format!("http://127.0.0.1:{port}/webkit_ok.bin");
    wk_ok.status = DownloadStatus::Paused;
    let ok_id = wk_ok.id.clone();
    engine.db.upsert_download(&wk_ok, true).unwrap();
    engine.downloads.write().insert(ok_id.clone(), wk_ok);

    assert!(engine.resume_download(&ok_id));
    let done_ok = wait_until(Duration::from_secs(10), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == ok_id && d.status == DownloadStatus::Completed)
    })
    .await;
    assert!(
        done_ok,
        "webkit item with live resolved_url should resume and complete via HTTP"
    );
    assert_eq!(fs::read(dl_dir.join("webkit_ok.bin")).unwrap(), ok_payload);

    // Case 2: `"webkit"` item whose `resolved_url` returns HTTP 403 -> actionable "browser" error
    let mut wk_403 = DownloadItem::new(
        format!("http://127.0.0.1:{port}/page/2"),
        "webkit_403.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    wk_403.engine = "webkit".into();
    wk_403.quality_label = "Browser Stream".into();
    wk_403.resolved_url = format!("http://127.0.0.1:{port}/webkit_expired_403.bin");
    wk_403.status = DownloadStatus::Failed;
    let id_403 = wk_403.id.clone();
    engine.db.upsert_download(&wk_403, true).unwrap();
    engine.downloads.write().insert(id_403.clone(), wk_403);

    assert!(engine.retry_download(&id_403));
    let failed_403 =
        wait_until(Duration::from_secs(10), || {
            engine.snapshot().downloads.iter().any(|d| {
                d.id == id_403 && d.status == DownloadStatus::Failed && !d.error.is_empty()
            })
        })
        .await;
    assert!(failed_403);
    {
        let err = engine.downloads.read().get(&id_403).unwrap().error.clone();
        assert!(
            !err.contains("Unsupported download engine"),
            "must never fail with Unsupported download engine: {err}"
        );
        assert!(
            err.to_ascii_lowercase().contains("browser") && err.contains("Verify in App"),
            "403 failure must guide user to Verify in App / browser: {err}"
        );
    }

    // Case 3: `"webkit"` item whose `resolved_url` returns HTML gate -> actionable "browser" error
    let mut wk_html = DownloadItem::new(
        format!("http://127.0.0.1:{port}/page/3"),
        "webkit_html.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    wk_html.engine = "webkit".into();
    wk_html.quality_label = "Browser Stream".into();
    wk_html.resolved_url = format!("http://127.0.0.1:{port}/webkit_html_gate.bin");
    wk_html.status = DownloadStatus::Paused;
    let id_html = wk_html.id.clone();
    engine.db.upsert_download(&wk_html, true).unwrap();
    engine.downloads.write().insert(id_html.clone(), wk_html);

    assert!(engine.force_start_download(&id_html));
    let failed_html =
        wait_until(Duration::from_secs(10), || {
            engine.snapshot().downloads.iter().any(|d| {
                d.id == id_html && d.status == DownloadStatus::Failed && !d.error.is_empty()
            })
        })
        .await;
    assert!(failed_html);
    {
        let err = engine.downloads.read().get(&id_html).unwrap().error.clone();
        assert!(!err.contains("Unsupported download engine"));
        assert!(
            err.to_ascii_lowercase().contains("browser") && err.contains("Verify in App"),
            "HTML failure must guide user to Verify in App / browser: {err}"
        );
    }

    // Case 4: `"webkit"` item with empty `resolved_url` (e.g. after redownload_item) -> immediate "browser" error
    let mut wk_empty = DownloadItem::new(
        "https://filehost.example/page/4".into(),
        "webkit_empty.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    wk_empty.engine = "webkit".into();
    wk_empty.quality_label = "Browser Stream".into();
    wk_empty.resolved_url.clear();
    wk_empty.status = DownloadStatus::Paused;
    let id_empty = wk_empty.id.clone();
    engine.db.upsert_download(&wk_empty, true).unwrap();
    engine.downloads.write().insert(id_empty.clone(), wk_empty);

    assert!(engine.force_start_download(&id_empty));
    let failed_empty =
        wait_until(Duration::from_secs(5), || {
            engine.snapshot().downloads.iter().any(|d| {
                d.id == id_empty && d.status == DownloadStatus::Failed && !d.error.is_empty()
            })
        })
        .await;
    assert!(failed_empty);
    {
        let err = engine
            .downloads
            .read()
            .get(&id_empty)
            .unwrap()
            .error
            .clone();
        assert!(!err.contains("Unsupported download engine"));
        assert!(
            err.to_ascii_lowercase().contains("browser") && err.contains("Verify in App"),
            "empty resolved_url must immediately return browser recapture guidance: {err}"
        );
    }

    engine.shutdown().await;
}

// ── Test 19: Pass-3 Finding 3 — Paused Single-Stream HTTP Resume Preserves Own .aetherpart ──

#[tokio::test]
async fn paused_single_stream_http_resume_keeps_own_aetherpart_when_zero_byte_sibling_collides() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    // 64 KiB deterministic payload; first 16 KiB already downloaded as a paused single-stream `.aetherpart`
    let full_payload: Vec<u8> = (0..65536u32).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let partial_len = 16384usize;
    let part_file = dl_dir.join("single_resume.bin.aetherpart");
    fs::write(&part_file, &full_payload[..partial_len]).unwrap();

    let mut routes = HashMap::new();
    routes.insert(
        "/single_resume.bin".into(),
        MockRoute::File {
            data: Arc::new(full_payload.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"single-v1\"".into(),
            delay_ms: 0,
        },
    );
    let port = start_mock_http_server(routes).await;

    let engine = make_test_engine(dir.path());
    engine
        .update_settings(|s| {
            s.chunks_per_download = 1;
        })
        .unwrap();

    // Colliding zero-byte paused sibling sharing the same filename (legacy/direct DB entry)
    let mut zero_sibling = DownloadItem::new(
        "https://example.com/other/single_resume.bin".into(),
        "single_resume.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    zero_sibling.status = DownloadStatus::Paused;
    zero_sibling.downloaded_bytes = 0;
    zero_sibling.chunks.clear();
    let sib_id = zero_sibling.id.clone();
    engine.db.upsert_download(&zero_sibling, true).unwrap();
    engine
        .downloads
        .write()
        .insert(sib_id.clone(), zero_sibling);

    // Paused single-stream HTTP download (`chunks` empty, `downloaded_bytes > 0`)
    let mut single_owner = DownloadItem::new(
        format!("http://127.0.0.1:{port}/single_resume.bin"),
        "single_resume.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    single_owner.status = DownloadStatus::Paused;
    single_owner.downloaded_bytes = partial_len as u64;
    single_owner.total_bytes = full_payload.len() as u64;
    single_owner.supports_range = true;
    single_owner.etag = "\"single-v1\"".into();
    single_owner.chunks.clear();
    let owner_id = single_owner.id.clone();
    engine.db.upsert_download(&single_owner, true).unwrap();
    engine
        .downloads
        .write()
        .insert(owner_id.clone(), single_owner);

    assert!(engine.force_start_download(&owner_id));

    let done = wait_until(Duration::from_secs(10), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == owner_id && d.status == DownloadStatus::Completed)
    })
    .await;
    assert!(
        done,
        "paused single-stream HTTP item should resume and complete"
    );

    // Must have kept its own filename (not abandoned its `.aetherpart` for `single_resume (1).bin`)!
    assert_eq!(
        engine.downloads.read().get(&owner_id).unwrap().filename,
        "single_resume.bin",
        "paused single-stream download with downloaded_bytes > 0 must NOT abandon its own .aetherpart"
    );
    assert!(
        !part_file.exists(),
        "resumed .aetherpart should be promoted to final file"
    );
    assert_eq!(
        fs::read(dl_dir.join("single_resume.bin")).unwrap(),
        full_payload
    );

    engine.shutdown().await;
}

// ── Test 20: Pass-8 Finding 1 — Off-Tokio UI Thread Sync Calls & No-Runtime Safety ─────────

fn wait_until_sync<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    pred()
}

#[test]
fn off_tokio_ui_thread_sync_methods_succeed_with_attached_runtime_handle() {
    assert!(
        tokio::runtime::Handle::try_current().is_err(),
        "regression test must execute on a plain OS thread without an entered Tokio runtime"
    );

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();

    let payload_direct = b"direct-url-off-tokio-bytes".to_vec();
    let payload_resume = b"resume-off-tokio-bytes".to_vec();
    let payload_force = b"force-start-off-tokio-bytes".to_vec();
    let payload_start_all = b"start-all-off-tokio-bytes".to_vec();

    let mut routes = HashMap::new();
    routes.insert(
        "/sync_direct.bin".into(),
        MockRoute::File {
            data: Arc::new(payload_direct.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"sd-1\"".into(),
            delay_ms: 0,
        },
    );
    routes.insert(
        "/sync_resume.bin".into(),
        MockRoute::File {
            data: Arc::new(payload_resume.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"sr-1\"".into(),
            delay_ms: 0,
        },
    );
    routes.insert(
        "/sync_force.bin".into(),
        MockRoute::File {
            data: Arc::new(payload_force.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"sf-1\"".into(),
            delay_ms: 0,
        },
    );
    routes.insert(
        "/sync_start_all.bin".into(),
        MockRoute::File {
            data: Arc::new(payload_start_all.clone()),
            content_type: "application/octet-stream".into(),
            etag: "\"sa-1\"".into(),
            delay_ms: 0,
        },
    );
    let port = rt.block_on(start_mock_http_server(routes));

    // Confirm we are STILL off any Tokio runtime after block_on returns
    assert!(tokio::runtime::Handle::try_current().is_err());

    // Create AetherEngine outside Tokio, attach handle WITHOUT `rt.enter()`, and start background tasks
    let engine = AetherEngine::open(&dir.path().join("off_tokio.db")).unwrap();
    engine.set_runtime_handle(rt.handle().clone());
    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.auto_discover_local_proxies = false;
            s.notifications = false;
            s.chunks_per_download = 2;
            s.max_concurrent = 4;
            // Trigger the torrent-limit async propagation spawn path from off-Tokio thread
            s.speed_limit_kbps = 8192;
            s.torrent_upload_limit_kbps = 1024;
            s.torrent_max_peers = 50;
            s.torrent_sequential = true;
        })
        .unwrap();
    assert!(tokio::runtime::Handle::try_current().is_err());

    engine.start_background_tasks();
    assert!(tokio::runtime::Handle::try_current().is_err());

    // 1. grab_links_from_text
    let grabbed_n = engine.grab_links_from_text("data:text/plain;base64,T2ZmVG9raW8=", Some(false));
    assert_eq!(grabbed_n, 1);
    assert!(wait_until_sync(Duration::from_secs(5), || {
        let snap = engine.grabber_snapshot();
        snap.analyzing_count == 0 && snap.items.len() == 1
    }));

    // 2. add_direct_urls (auto-start = true -> downloads directly via HTTP)
    assert!(tokio::runtime::Handle::try_current().is_err());
    let direct_n =
        engine.add_direct_urls(&format!("http://127.0.0.1:{port}/sync_direct.bin"), true);
    assert_eq!(direct_n, 1);
    assert!(
        wait_until_sync(Duration::from_secs(10), || {
            engine
                .snapshot()
                .downloads
                .iter()
                .any(|d| d.filename == "sync_direct.bin" && d.status == DownloadStatus::Completed)
        }),
        "add_direct_urls from plain OS thread must complete download"
    );
    assert_eq!(
        fs::read(dl_dir.join("sync_direct.bin")).unwrap(),
        payload_direct
    );

    // 3. resume_download
    let mut resume_item = DownloadItem::new(
        format!("http://127.0.0.1:{port}/sync_resume.bin"),
        "sync_resume.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    resume_item.status = DownloadStatus::Paused;
    let resume_id = resume_item.id.clone();
    engine.enqueue_items(vec![resume_item]).unwrap();
    assert!(tokio::runtime::Handle::try_current().is_err());
    assert!(engine.resume_download(&resume_id));
    assert!(wait_until_sync(Duration::from_secs(10), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == resume_id && d.status == DownloadStatus::Completed)
    }));
    assert_eq!(
        fs::read(dl_dir.join("sync_resume.bin")).unwrap(),
        payload_resume
    );

    // 4. force_start_download
    let mut force_item = DownloadItem::new(
        format!("http://127.0.0.1:{port}/sync_force.bin"),
        "sync_force.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    force_item.status = DownloadStatus::Paused;
    let force_id = force_item.id.clone();
    engine.enqueue_items(vec![force_item]).unwrap();
    assert!(tokio::runtime::Handle::try_current().is_err());
    assert!(engine.force_start_download(&force_id));
    assert!(wait_until_sync(Duration::from_secs(10), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == force_id && d.status == DownloadStatus::Completed)
    }));
    assert_eq!(
        fs::read(dl_dir.join("sync_force.bin")).unwrap(),
        payload_force
    );

    // 5. start_all
    let mut start_all_item = DownloadItem::new(
        format!("http://127.0.0.1:{port}/sync_start_all.bin"),
        "sync_start_all.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    start_all_item.status = DownloadStatus::Paused;
    let start_all_id = start_all_item.id.clone();
    engine.enqueue_items(vec![start_all_item]).unwrap();
    assert!(tokio::runtime::Handle::try_current().is_err());
    assert!(engine.start_all() >= 1);
    assert!(wait_until_sync(Duration::from_secs(10), || {
        engine
            .snapshot()
            .downloads
            .iter()
            .any(|d| d.id == start_all_id && d.status == DownloadStatus::Completed)
    }));
    assert_eq!(
        fs::read(dl_dir.join("sync_start_all.bin")).unwrap(),
        payload_start_all
    );

    // 6. update_settings (live limiter + async torrent limits)
    assert!(tokio::runtime::Handle::try_current().is_err());
    engine
        .update_settings(|s| {
            s.speed_limit_kbps = 4096;
            s.torrent_upload_limit_kbps = 512;
            s.torrent_max_peers = 32;
            s.torrent_sequential = false;
        })
        .unwrap();
    assert_eq!(engine.limiter.limit_kbps(), 4096);

    // 7. add_proxies_from_text & clear_all_proxies
    assert!(tokio::runtime::Handle::try_current().is_err());
    let added = engine
        .add_proxies_from_text("http://127.0.0.1:18080 #OffTokioProxy")
        .unwrap();
    assert_eq!(added.len(), 1);
    engine.clear_all_proxies().unwrap();
    assert!(engine.proxies.list_entries().is_empty());

    // 8. clear_host_cooldown (with a quota-cooling paused item so auto-resume + schedule fires)
    engine
        .quotas
        .set_cooldown("cooldown-off-tokio.test", 120.0, "test", true, "direct");
    assert!(tokio::runtime::Handle::try_current().is_err());
    engine.clear_host_cooldown("cooldown-off-tokio.test", None);
    assert_eq!(engine.quotas.get_snapshot().active_route_cooldowns, 0);

    // 9. Clean shutdown on the runtime
    rt.block_on(engine.shutdown());
}

#[test]
fn sync_methods_without_runtime_handle_never_panic_or_wedge_state() {
    assert!(
        tokio::runtime::Handle::try_current().is_err(),
        "test must run outside any Tokio runtime"
    );

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    let engine = AetherEngine::open(&dir.path().join("no_rt.db")).unwrap();

    // Must not panic and must not wedge `bg_started`
    engine.start_background_tasks();

    // update_settings with torrent limit changes must persist cleanly without panicking
    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.auto_discover_local_proxies = false;
            s.notifications = false;
            s.speed_limit_kbps = 2048;
            s.torrent_upload_limit_kbps = 512;
        })
        .unwrap();
    assert_eq!(engine.limiter.limit_kbps(), 2048);

    // grab_links_from_text & add_direct_urls must return 0 and NOT wedge `analyzing_count`
    assert_eq!(
        engine.grab_links_from_text("https://example.com/a.bin\nhttps://example.com/b.bin", None),
        0
    );
    assert_eq!(engine.grabber_snapshot().analyzing_count, 0);
    assert_eq!(engine.add_direct_urls("https://example.com/c.bin", true), 0);
    assert_eq!(engine.grabber_snapshot().analyzing_count, 0);

    // Enqueue a Queued data-URI download -> `schedule_queued_downloads` must NOT wedge it in Downloading
    let mut item = DownloadItem::new(
        "data:text/plain;base64,Tk9SVA==".into(),
        "no_rt.txt".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.engine = "data".into();
    item.status = DownloadStatus::Queued;
    let id = item.id.clone();
    engine.enqueue_items(vec![item]).unwrap();
    assert_eq!(
        engine.downloads.read().get(&id).unwrap().status,
        DownloadStatus::Queued,
        "item must stay Queued (not Downloading) when no runtime handle is attached"
    );
    assert_eq!(engine.active_worker_count(), 0);

    // force_start_download must return false and NOT wedge status in Downloading
    assert!(!engine.force_start_download(&id));
    assert_eq!(
        engine.downloads.read().get(&id).unwrap().status,
        DownloadStatus::Queued
    );
    assert_eq!(engine.active_worker_count(), 0);

    // Other sync controls that call schedule_queued_downloads must also succeed cleanly
    assert_eq!(engine.start_all(), 0);
    let _ = engine
        .add_proxies_from_text("http://127.0.0.1:18081 #NoRtProxy")
        .unwrap();
    engine.clear_all_proxies().unwrap();
    engine.clear_host_cooldown("no-rt.test", None);
    assert_eq!(
        engine.downloads.read().get(&id).unwrap().status,
        DownloadStatus::Queued
    );

    // Now attach a real runtime AFTER the no-runtime calls and verify nothing was wedged:
    // `start_background_tasks` actually starts and schedules the still-Queued item to completion!
    let rt = tokio::runtime::Runtime::new().unwrap();
    engine.set_runtime_handle(rt.handle().clone());
    engine.start_background_tasks();
    assert!(
        wait_until_sync(Duration::from_secs(5), || {
            engine
                .snapshot()
                .downloads
                .iter()
                .any(|d| d.id == id && d.status == DownloadStatus::Completed)
        }),
        "attaching runtime handle later must recover cleanly and complete the previously queued item"
    );
    assert_eq!(
        fs::read_to_string(dl_dir.join("no_rt.txt")).unwrap(),
        "NORT"
    );

    rt.block_on(engine.shutdown());
}

// ── Test 22: Instant Pause & Cancel Wakeups on Stalled Sockets (<100ms) ────────────────────

#[tokio::test]
async fn instant_pause_and_cancel_wake_stalled_http_sockets_immediately() {
    use tokio::io::AsyncReadExt;

    let dir = tempdir().unwrap();
    let engine = make_test_engine(dir.path());
    engine
        .update_settings(|s| {
            s.chunks_per_download = 1;
        })
        .unwrap();

    // Mock TCP server that answers headers + 16 bytes, signals readiness, then stalls forever
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let req_notify = Arc::new(tokio::sync::Notify::new());
    let req_notify_srv = Arc::clone(&req_notify);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let n_srv = Arc::clone(&req_notify_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let method = req.split_whitespace().next().unwrap_or("GET");
                if method.eq_ignore_ascii_case("HEAD") {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1048576\r\nAccept-Ranges: none\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    return;
                }
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1048576\r\nAccept-Ranges: none\r\n\r\n";
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&[0x42u8; 16]).await;
                let _ = sock.flush().await;
                n_srv.notify_waiters();
                // Stall socket open indefinitely
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });

    let dl_dir = dir.path().join("downloads");
    let mut item = DownloadItem::new(
        format!("http://127.0.0.1:{port}/stalled.bin"),
        "stalled.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.supports_range = false;
    let id = item.id.clone();

    let notified_pause = req_notify.notified();
    tokio::pin!(notified_pause);
    notified_pause.as_mut().enable();
    engine.enqueue_items(vec![item]).unwrap();
    tokio::time::timeout(Duration::from_secs(5), notified_pause)
        .await
        .expect("worker must connect to stalled mock server");

    // 1. Instant Pause on stalled socket must unwind worker well under 150ms (vs 30s stall timeout)
    let pause_t0 = Instant::now();
    assert!(engine.pause_download(&id));
    let unwound_pause = wait_until(Duration::from_secs(2), || !engine.has_active_worker(&id)).await;
    let pause_elapsed = pause_t0.elapsed();
    assert!(unwound_pause, "paused worker must unwind");
    assert!(
        pause_elapsed < Duration::from_millis(150),
        "instant pause_notify wakeup should unwind stalled socket in <150ms (took {:?})",
        pause_elapsed
    );

    // 2. Resume and then instant Cancel (`remove_download`) on stalled socket must also unwind fast!
    let notified_cancel = req_notify.notified();
    tokio::pin!(notified_cancel);
    notified_cancel.as_mut().enable();
    assert!(engine.resume_download(&id));
    tokio::time::timeout(Duration::from_secs(5), notified_cancel)
        .await
        .expect("resumed worker must reconnect to stalled mock server");

    let cancel_t0 = Instant::now();
    assert!(engine.remove_download(&id, true).await);
    let cancel_elapsed = cancel_t0.elapsed();
    assert!(
        cancel_elapsed < Duration::from_millis(150),
        "instant cancel_notify wakeup should unwind stalled socket in <150ms (took {:?})",
        cancel_elapsed
    );

    server.abort();
    engine.shutdown().await;
}
