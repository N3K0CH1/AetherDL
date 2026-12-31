// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

#![allow(unused_imports)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc, oneshot};

use aether_core::models::RouteSpec;
use aether_core::platform::default_download_dir;

use crate::cdp::CdpClient;
use crate::policy::{
    CaptureBrowserKind, CaptureBrowserSpec, CdpResponseClassification, DEFAULT_CAPTURE_USER_AGENT,
    build_chromium_launch_args, is_preintercept_bypassed,
};
use crate::{CaptureError, CaptureEvent, CaptureResult, PreInterceptVerdict};

use super::fetch::should_treat_preintercept_as_slot_busy;
use super::flow::extract_eval_string_result;
#[cfg(unix)]
use super::launcher::is_proc_stat_zombie;
use super::launcher::{resolve_headless_resume_url, upstream_socks_relay_sig};
use super::*;

#[cfg(test)]
mod core_tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use tempfile::tempdir;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;
    use tokio_tungstenite::tungstenite::Message;

    #[test]
    fn profile_crash_normalization_liveness_staging_pruning_and_containment() {
        let dir = tempdir().unwrap();
        let prof = dir.path().join("profile");
        let default_dir = prof.join("Default");
        fs::create_dir_all(&default_dir).unwrap();
        let prefs = default_dir.join("Preferences");
        fs::write(
            &prefs,
            r#"{"profile":{"exit_type":"Crashed","exited_cleanly":false,"name":"Capture"}}"#,
        )
        .unwrap();

        normalize_profile_exit_state(&prof);
        let updated: Value = serde_json::from_str(&fs::read_to_string(&prefs).unwrap()).unwrap();
        assert_eq!(updated["profile"]["exit_type"], json!("Normal"));
        assert_eq!(updated["profile"]["exited_cleanly"], json!(true));

        // Unix SingletonLock liveness check
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let lock = prof.join("SingletonLock");
            // Live current process PID -> live = true
            symlink(format!("localhost-{}", std::process::id()), &lock).unwrap();
            assert!(is_chromium_profile_live(&prof));
            fs::remove_file(&lock).unwrap();
            // Dead high PID -> live = false
            symlink("localhost-99999999", &lock).unwrap();
            assert!(!is_chromium_profile_live(&prof));
            fs::remove_file(&lock).unwrap();
            // Flatpak PID-namespace PID 2 (collides with host kthreadd / EPERM) & PID 1 -> live = false
            symlink("N3K0-BAZZITE-2", &lock).unwrap();
            assert!(!is_chromium_profile_live(&prof));
            fs::remove_file(&lock).unwrap();
            symlink("localhost-1", &lock).unwrap();
            assert!(!is_chromium_profile_live(&prof));
        }

        // Staging path containment rejects traversal and symlinks
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let ok_file = staging.join("dl-1234.bin");
        fs::write(&ok_file, b"ok").unwrap();
        assert!(resolve_safe_staging_path(&ok_file.to_string_lossy(), &[&staging]).is_some());

        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"secret").unwrap();
        assert!(resolve_safe_staging_path(&outside.to_string_lossy(), &[&staging]).is_none());
        let traversal = staging.join("..").join("outside.txt");
        assert!(resolve_safe_staging_path(&traversal.to_string_lossy(), &[&staging]).is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let evil_link = staging.join("evil.bin");
            symlink(&outside, &evil_link).unwrap();
            assert!(resolve_safe_staging_path(&evil_link.to_string_lossy(), &[&staging]).is_none());
        }

        // Dead ephemeral profile pruning
        let dead_ep = dir.path().join("profile-session-12345");
        fs::create_dir_all(&dead_ep).unwrap();
        prune_stale_staging_dir(&staging, &HashSet::new(), None);
        assert!(!dead_ep.exists());
    }

    #[tokio::test]
    async fn fileq_single_slot_contention_aborts_chrome_waits_450ms_and_emits_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let methods_srv = methods_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                methods_srv.lock().push(method.clone());
                let resp = match method.as_str() {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/slot-test");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.context.orig_url = "https://fileq.net/abc123".into();
        }

        let ctx = mgr.shared.inner.lock().context.clone();
        let mgr_task = mgr.clone();
        let started = Instant::now();
        let handle = tokio::spawn(async move {
            mgr_task
                .handle_preintercept_download(
                    "https://s2.fileq.net/d/1234567890ab/archive.zip".into(),
                    HashMap::new(),
                    ctx,
                    "https://fileq.net/abc123".into(),
                    DEFAULT_CAPTURE_USER_AGENT.into(),
                    1,
                    0,
                    "REQ-1".into(),
                    true,
                    Some(CdpResponseClassification {
                        is_download: true,
                        filename: "archive.zip".into(),
                        content_length: 1024 * 1024,
                        supports_range: true,
                    }),
                    None,
                )
                .await;
        });

        // Expect PreInterceptDownload and respond with 503 single-slot contention
        let mut saw_retry = false;
        let mut saw_completed = false;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .ok()
            .flatten()
        {
            match ev {
                CaptureEvent::PreInterceptDownload { verdict_tx, .. } => {
                    let _ = verdict_tx.send(PreInterceptVerdict::Rejected {
                        reason: "HTTP 503 Parallel downloads are not allowed".into(),
                    });
                }
                CaptureEvent::PreInterceptRetry {
                    filename,
                    verdict_tx,
                    ..
                } => {
                    assert_eq!(filename, "archive.zip");
                    assert!(
                        started.elapsed() >= Duration::from_millis(400),
                        "must wait ~450ms after aborting Chrome before native retry"
                    );
                    if let Some(vtx) = verdict_tx {
                        let _ = vtx.send(PreInterceptVerdict::Claimed);
                    }
                    saw_retry = true;
                }
                CaptureEvent::Completed(res) => {
                    assert_eq!(res.filename, "archive.zip");
                    saw_completed = true;
                    break;
                }
                _ => {}
            }
        }
        handle.await.unwrap();
        assert!(saw_retry, "expected PreInterceptRetry event");
        assert!(saw_completed, "expected Completed event");
        assert!(
            methods_seen.lock().iter().any(|m| m == "Fetch.failRequest"),
            "expected Chrome paused Response to be aborted via Fetch.failRequest"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn human_gate_enforces_zero_click_and_emits_captcha_required() {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 5;
            inner.context.orig_url = "https://1fichier.com/?xyz".into();
            inner.current_url = "https://1fichier.com/?xyz".into();
        }

        let probe_json = json!({
            "state": "human_gate",
            "reason": "turnstile",
            "url": "https://1fichier.com/?xyz",
            "seconds": 0
        })
        .to_string();

        mgr.handle_flow_probe_result(&probe_json, 5, "SID-1", false)
            .await;

        let mut saw_activity = false;
        let mut saw_captcha = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::Activity(a) if a.state == "human_gate" && a.browser_visible => {
                    saw_activity = true;
                }
                CaptureEvent::CaptchaRequired { host, .. } if host == "1fichier.com" => {
                    saw_captcha = true;
                }
                _ => {}
            }
        }
        assert!(saw_activity);
        assert!(saw_captcha);
        assert_eq!(
            mgr.shared.inner.lock().flow_step_count,
            0,
            "0-click policy violated"
        );
    }

    #[tokio::test]
    async fn cancel_bumps_session_seq_and_emits_cancelled() {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        mgr.shared.inner.lock().event_tx = Some(tx);
        let seq1 = mgr.session_seq();
        let seq2 = mgr.cancel().await;
        assert!(seq2 > seq1);
        let ev = rx.try_recv().unwrap();
        assert!(matches!(ev, CaptureEvent::Cancelled));
    }
}

#[cfg(test)]
mod extra_chromium_tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;
    use tokio_tungstenite::tungstenite::Message;

    #[tokio::test]
    async fn negative_preintercept_verdict_bypasses_exact_url_and_resumes_chrome() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let methods_srv = methods_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                methods_srv.lock().push(method.clone());
                let resp = match method.as_str() {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/reject-test");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 2;
            inner.context.orig_url = "https://cdn-host.example/file/1".into();
            inner.context.auto_advance = false;
        }

        let ctx = mgr.shared.inner.lock().context.clone();
        let bad_url = "https://dl1.cdn-host.example/download/fake-html-gate".to_string();
        let sibling_url = "https://dl1.cdn-host.example/download/real-file.zip";
        let mgr_task = mgr.clone();
        let bad_clone = bad_url.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .handle_preintercept_download(
                    bad_clone,
                    HashMap::new(),
                    ctx,
                    "https://cdn-host.example/file/1".into(),
                    DEFAULT_CAPTURE_USER_AGENT.into(),
                    2,
                    0,
                    "REQ-2".into(),
                    false,
                    None,
                    None,
                )
                .await;
        });

        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .ok()
            .flatten()
        {
            if let CaptureEvent::PreInterceptDownload { verdict_tx, .. } = ev {
                let _ = verdict_tx.send(PreInterceptVerdict::Rejected {
                    reason: "received text/html instead of binary".into(),
                });
                break;
            }
        }
        handle.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(is_preintercept_bypassed(&bad_url));
        assert!(!is_preintercept_bypassed(sibling_url));
        assert!(
            methods_seen
                .lock()
                .iter()
                .any(|m| m == "Fetch.continueRequest"),
            "expected paused Request to be resumed via Fetch.continueRequest"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn countdown_tracks_totals_and_reveals_on_three_identical_hidden_ticks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let set_bounds_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sb_srv = set_bounds_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                let resp = match method {
                    "Browser.getWindowForTarget" => json!({
                        "id": id,
                        "result": { "windowId": 7, "bounds": { "left": -2400, "top": -2400, "windowState": "normal" } }
                    }),
                    "Browser.setWindowBounds" => {
                        sb_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                        json!({ "id": id, "result": {} })
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/stall-test");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 9;
            inner.targets.set_primary("T1", Some("S1"));
            inner.window_hidden = true;
            inner.context.orig_url = "https://host.example/file".into();
            inner.current_url = "https://host.example/file".into();
        }

        let tick_15 =
            json!({"state": "countdown", "seconds": 15, "url": "https://host.example/file"})
                .to_string();
        let tick_12 =
            json!({"state": "countdown", "seconds": 12, "url": "https://host.example/file"})
                .to_string();

        mgr.handle_flow_probe_result(&tick_15, 9, "S1", false).await;
        // Three identical ticks at 12s -> triggers stall reveal!
        mgr.handle_flow_probe_result(&tick_12, 9, "S1", false).await;
        mgr.handle_flow_probe_result(&tick_12, 9, "S1", false).await;
        mgr.handle_flow_probe_result(&tick_12, 9, "S1", false).await;

        let mut last_cd = None;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::Activity(a) = ev
                && a.state == "countdown"
            {
                last_cd = Some(a);
            }
        }
        let cd = last_cd.unwrap();
        assert_eq!(cd.countdown_seconds, 12);
        assert_eq!(cd.countdown_total, 15);
        assert!(
            cd.browser_visible,
            "stall after 3 identical ticks must reveal window"
        );
        assert!(set_bounds_seen.load(std::sync::atomic::Ordering::SeqCst));
        cdp.close().await;
    }

    #[tokio::test]
    async fn click_loop_enforces_popup_retry_cap_and_global_12_click_cap() {
        let mgr = CaptureSessionManager::new();
        let (tx, _rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 11;
            inner.context.orig_url = "https://host.example/file".into();
            inner.current_url = "https://host.example/file".into();
        }
        let click_probe =
            json!({"state": "clicked", "step": "Free Download", "url": "https://host.example/file"})
                .to_string();
        // 4 popup retries -> stops incrementing after 3 retries
        for _ in 0..5 {
            mgr.handle_flow_probe_result(&click_probe, 11, "S1", true)
                .await;
        }
        assert_eq!(
            mgr.shared.inner.lock().flow_step_count,
            MAX_POPUP_RETRY_CLICKS
        );

        // Fresh session: 15 normal clicks -> capped strictly at 12
        {
            let mut inner = mgr.shared.inner.lock();
            inner.session_seq = 12;
            inner.flow_step_count = 0;
            inner.popup_retry_count = 0;
        }
        for _ in 0..15 {
            mgr.handle_flow_probe_result(&click_probe, 12, "S1", false)
                .await;
        }
        assert_eq!(
            mgr.shared.inner.lock().flow_step_count,
            MAX_FLOW_CLICK_STEPS
        );
    }

    #[test]
    fn launch_args_match_v1_8_14_flags_for_headless_and_visible_with_proxy() {
        let prof = Path::new("/tmp/aether-prof");
        let headless_args = build_chromium_launch_args(
            prof,
            9222,
            "http://127.0.0.1:8888",
            false,
            true,
            true,
            None,
            &[],
        )
        .unwrap();
        assert!(headless_args.contains(&"--remote-debugging-port=9222".to_string()));
        assert!(headless_args.contains(&"--remote-debugging-address=127.0.0.1".to_string()));
        assert!(headless_args.contains(&"--password-store=basic".to_string()));
        assert!(headless_args.contains(&"--hide-crash-restore-bubble".to_string()));
        assert!(headless_args.contains(&"--disable-background-timer-throttling".to_string()));
        assert!(headless_args.contains(&"--window-size=1040,760".to_string()));
        assert!(headless_args.contains(&"--proxy-server=http://127.0.0.1:8888".to_string()));
        assert!(
            headless_args.contains(&"--proxy-bypass-list=<-loopback>".to_string()),
            "remote proxied session must emit --proxy-bypass-list=<-loopback>"
        );
        assert!(headless_args.contains(&"--headless=new".to_string()));

        let loopback_args = build_chromium_launch_args(
            prof,
            9222,
            "http://127.0.0.1:8888",
            true,
            true,
            true,
            None,
            &[],
        )
        .unwrap();
        assert!(
            loopback_args.contains(&"--proxy-bypass-list=localhost;127.0.0.1;[::1]".to_string())
        );

        let win_hidden_args = build_chromium_launch_args(
            prof,
            9223,
            "",
            false,
            true,
            false,
            Some((-3000, -2500)),
            &[],
        )
        .unwrap();
        assert!(win_hidden_args.contains(&"--window-position=-3000,-2500".to_string()));
        assert!(win_hidden_args.contains(&"--app=about:blank".to_string()));
        assert!(!win_hidden_args.contains(&"--headless=new".to_string()));
    }

    #[tokio::test]
    async fn terminate_proc_matches_cloned_cdp_via_same_connection_and_cleans_up() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = accept_async(tcp).await.unwrap();
                tokio::spawn(async move { while let Some(Ok(_)) = ws.next().await {} });
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/term-test");
        let cdp_active = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let cdp_other = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let cdp_clone = cdp_active.clone();

        let dir = tempfile::tempdir().unwrap();
        let ep = dir.path().join("profile-session-9999");
        fs::create_dir_all(&ep).unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp_active.clone());
            inner.ephemeral_profile_dir = Some(ep.clone());
        }

        // Unrelated CdpClient MUST NOT tear down the active connection
        mgr.terminate_proc(Some(&cdp_other)).await;
        assert!(mgr.shared.inner.lock().cdp.is_some());
        assert!(ep.exists());

        // Cloned CdpClient MUST match via same_connection() and clean up state + ephemeral profile
        mgr.terminate_proc(Some(&cdp_clone)).await;
        assert!(mgr.shared.inner.lock().cdp.is_none());
        assert!(cdp_active.is_closed());
        assert!(
            !ep.exists(),
            "ephemeral profile must be deleted on terminate_proc"
        );
        cdp_other.close().await;
    }

    #[tokio::test]
    async fn subframe_fetch_request_never_bypasses_gating_for_other_or_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let methods_srv = methods_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                methods_srv.lock().push(method);
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/subframe-req");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.targets.set_primary("MAIN-FRAME-1", None);
            inner.context.orig_url = "https://1fichier.com/?abc".into();
            inner.current_url = "https://1fichier.com/?abc".into();
        }

        // Third-party subframe with resourceType="Other" AND redirectedRequestId must NOT pre-intercept
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "R-SUB-1",
                "frameId": "THIRD-PARTY-IFRAME",
                "resourceType": "Other",
                "redirectedRequestId": "R-PREV",
                "request": {
                    "url": "https://evil-ad.example/download/payload.zip",
                    "method": "GET",
                    "headers": {}
                }
            }),
            None,
        )
        .await;

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!mgr.shared.inner.lock().preintercept_claimed);
        assert!(
            rx.try_recv().is_err(),
            "third-party subframe must not trigger pre-intercept"
        );
        assert!(
            methods_seen
                .lock()
                .iter()
                .any(|m| m == "Fetch.continueRequest")
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn download_will_begin_validates_frame_id_and_cancels_third_party_subframe() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let canceled_guids = Arc::new(Mutex::new(Vec::<String>::new()));
        let cg_srv = canceled_guids.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Browser.cancelDownload"
                    && let Some(g) = req["params"]["guid"].as_str()
                {
                    cg_srv.lock().push(g.to_string());
                }
                let resp = match method {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/dl-frame");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.targets.set_primary("MAIN-FRAME-1", None);
            inner.context.orig_url = "https://1fichier.com/?abc".into();
        }

        // Malicious third-party iframe download must be cancelled immediately
        mgr.on_download_will_begin(&json!({
            "guid": "G-EVIL",
            "frameId": "AD-IFRAME-99",
            "url": "https://evil-driveby.example/malware.exe",
            "suggestedFilename": "malware.exe"
        }))
        .await;
        assert!(canceled_guids.lock().contains(&"G-EVIL".to_string()));
        assert!(
            !mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-EVIL")
        );
        assert!(rx.try_recv().is_err());

        // Main-frame download is accepted
        mgr.on_download_will_begin(&json!({
            "guid": "G-MAIN",
            "frameId": "MAIN-FRAME-1",
            "url": "https://a-12.1fichier.com/c12345",
            "suggestedFilename": "archive.zip"
        }))
        .await;
        assert!(!canceled_guids.lock().contains(&"G-MAIN".to_string()));
        assert!(
            mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-MAIN")
        );
        let ev = rx.try_recv().unwrap();
        assert!(matches!(ev, CaptureEvent::BrowserStreamStarted { guid, .. } if guid == "G-MAIN"));
        cdp.close().await;
    }

    #[tokio::test]
    async fn preintercept_cancel_during_cookie_export_aborts_fetch_and_superseded_never_emits() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let failed_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let fr_srv = failed_reqs.clone();
        let release_cookies = Arc::new(Notify::new());
        let rc_srv = release_cookies.clone();
        let cookies_entered = Arc::new(Notify::new());
        let ce_srv = cookies_entered.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.getCookies" {
                    ce_srv.notify_one();
                    rc_srv.notified().await;
                    let resp = json!({ "id": id, "result": { "cookies": [] } });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                } else {
                    if method == "Fetch.failRequest"
                        && let Some(rid) = req["params"]["requestId"].as_str()
                    {
                        fr_srv.lock().push(rid.to_string());
                    }
                    let resp = json!({ "id": id, "result": {} });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/cancel-race");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.cancel_gen = 0;
            inner.context.orig_url = "https://host.example/file".into();
        }
        let ctx = mgr.shared.inner.lock().context.clone();
        let mgr_task = mgr.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .handle_preintercept_download(
                    "https://dl1.host.example/file.zip".into(),
                    HashMap::new(),
                    ctx,
                    "https://host.example/file".into(),
                    DEFAULT_CAPTURE_USER_AGENT.into(),
                    1,
                    0,
                    "REQ-CANCEL-1".into(),
                    false,
                    None,
                    None,
                )
                .await;
        });

        // Wait until cookie export is in flight, then cancel
        cookies_entered.notified().await;
        mgr.cancel().await;
        release_cookies.notify_one();
        handle.await.unwrap();

        assert!(
            failed_reqs.lock().contains(&"REQ-CANCEL-1".to_string()),
            "paused Fetch request MUST be aborted when cancelled during cookie export"
        );
        // Drain Cancelled + Activity events; verify no PreInterceptDownload/Retry/Completed leaked
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(
                    ev,
                    CaptureEvent::PreInterceptDownload { .. }
                        | CaptureEvent::PreInterceptRetry { .. }
                        | CaptureEvent::Completed(_)
                ),
                "cancelled/superseded session must never emit pre-intercept or completion events"
            );
        }

        // Also directly test complete_preintercept for a superseded session_seq
        mgr.complete_preintercept(
            1, // stale seq (cancel bumped session_seq to 2)
            CaptureResult {
                orig_url: "https://host.example/file".into(),
                final_url: "https://dl1.host.example/file.zip".into(),
                filename: "file.zip".into(),
                referer: String::new(),
                user_agent: String::new(),
                cookie_header: String::new(),
                headers: HashMap::new(),
                host_key: String::new(),
                route_id: "direct".into(),
                content_length: 100,
                supports_range: true,
                downloaded_file: None,
            },
        )
        .await;
        assert!(
            rx.try_recv().is_err(),
            "superseded session_seq must never emit Completed"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn proxy_url_credentials_split_strips_userinfo_and_supplies_fetch_auth() {
        let (srv, user, pass) =
            split_proxy_url_credentials("http://aether:tok%3A123%21@127.0.0.1:45678", "", "");
        assert_eq!(srv, "http://127.0.0.1:45678");
        assert_eq!(user, "aether");
        assert_eq!(pass, "tok:123!");

        let (srv2, user2, pass2) =
            split_proxy_url_credentials("http://127.0.0.1:45678", "u1", "p1");
        assert_eq!(srv2, "http://127.0.0.1:45678");
        assert_eq!(user2, "u1");
        assert_eq!(pass2, "p1");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let auth_payload = Arc::new(Mutex::new(None::<Value>));
        let ap_srv = auth_payload.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                if req["method"].as_str() == Some("Fetch.continueWithAuth") {
                    *ap_srv.lock() = Some(req["params"]["authChallengeResponse"].clone());
                }
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/proxy-auth");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.proxy_auth = (user.clone(), pass.clone());
        }
        mgr.on_fetch_auth_required(
            &json!({
                "requestId": "AUTH-1",
                "authChallenge": { "source": "Proxy" }
            }),
            None,
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        let sent = auth_payload
            .lock()
            .clone()
            .expect("expected Fetch.continueWithAuth");
        assert_eq!(sent["response"], "ProvideCredentials");
        assert_eq!(sent["username"], "aether");
        assert_eq!(sent["password"], "tok:123!");
        cdp.close().await;

        // End-to-end check against real LocalSocksHttpRelay Basic auth via resolve_proxy_endpoint
        let mut req = CaptureSessionRequest::new("https://example.com/file.zip");
        req.route = RouteSpec {
            route_id: "socks-test".into(),
            label: "SOCKS5".into(),
            proxy_url: Some("socks5h://u:p@127.0.0.1:9".into()),
            redacted_url: "socks5h://***@127.0.0.1:9".into(),
            is_direct: false,
            scheme: "socks5h".into(),
            host: "127.0.0.1".into(),
            port: 9,
            username: "u".into(),
            password: "p".into(),
            local_address: None,
        };
        let ((relay_srv, relay_user, relay_pass), relay_opt, upstream_sig_opt) =
            mgr.resolve_proxy_endpoint(&req).await.unwrap();
        let relay = relay_opt.expect("authenticated socks5h must start LocalSocksHttpRelay");
        assert!(upstream_sig_opt.is_some());
        assert_eq!(relay_srv, relay.listen_url);
        assert!(
            !relay_srv.contains('@'),
            "--proxy-server arg must NEVER embed credentials"
        );
        assert_eq!(relay_user, relay.auth_username);
        assert_eq!(relay_pass, relay.auth_password);
        assert!(!relay_pass.is_empty());
    }

    #[tokio::test]
    async fn unwrap_mode_exempts_magnet_links_and_missing_staging_file_fails_cleanly() {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Test";
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 3;
            inner.targets.set_primary("MAIN-1", None);
            inner.unwrap_mode = true;
            inner.context.orig_url = "https://short.example/go".into();
        }
        mgr.on_target_changed(&json!({
            "targetInfo": {
                "type": "page",
                "targetId": "POPUP-1",
                "url": magnet
            }
        }))
        .await;

        let mut saw_unwrapped = false;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::UnwrappedUrl { url } = ev {
                assert_eq!(url, magnet);
                saw_unwrapped = true;
            }
        }
        assert!(
            saw_unwrapped,
            "unwrap_mode must emit magnet: links without SSRF rejection"
        );

        #[cfg(unix)]
        {
            assert!(is_proc_stat_zombie(
                "4242 (chrome (main)) Z 1 4242 4242 0 -1"
            ));
            assert!(is_proc_stat_zombie("4242 (chromium) X 1 4242"));
            assert!(!is_proc_stat_zombie(
                "4242 (chrome (main)) S 1 4242 4242 0 -1"
            ));
            assert!(!is_proc_stat_zombie("4242 (chromium) R 1 4242"));
        }

        // finalize_completed_browser_stream MUST fail if file does not exist on disk
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let missing_path = staging.join("deleted-by-av.bin");
        let dl = LiveBrowserDownload {
            guid: "G-MISS".into(),
            orig_url: "https://example.com/a".into(),
            url: "https://example.com/a.bin".into(),
            filename: "a.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path: missing_path,
            total_bytes: 100,
            received_bytes: 100,
            last_bytes: 100,
            last_tick: Instant::now(),
            ewma_bps: 100.0,
            session_seq: 4,
            cancelled: false,
            completed: true,
        };
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx2);
            inner.session_seq = 4;
            inner.live_downloads.insert("G-MISS".into(), dl.clone());
        }
        mgr.finalize_completed_browser_stream(dl, staging).await;
        let mut saw_failed = false;
        while let Ok(ev) = rx2.try_recv() {
            assert!(!matches!(
                ev,
                CaptureEvent::BrowserStreamFinished { .. } | CaptureEvent::Completed(_)
            ));
            if matches!(ev, CaptureEvent::BrowserStreamFailed { guid, .. } if guid == "G-MISS") {
                saw_failed = true;
            }
        }
        assert!(
            saw_failed,
            "missing staging file must emit BrowserStreamFailed"
        );
    }

    #[tokio::test]
    async fn resolve_proxy_endpoint_reuses_live_socks_relay_on_matching_upstream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/relay-reuse");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let mut req = CaptureSessionRequest::new("https://example.com/a.zip");
        req.route = RouteSpec {
            route_id: "socks-1".into(),
            label: "SOCKS5".into(),
            proxy_url: Some("socks5h://alice:secret@127.0.0.1:9".into()),
            redacted_url: "socks5h://***@127.0.0.1:9".into(),
            is_direct: false,
            scheme: "socks5h".into(),
            host: "127.0.0.1".into(),
            port: 9,
            username: "alice".into(),
            password: "secret".into(),
            local_address: None,
        };

        let (sig1, relay1, up1) = mgr.resolve_proxy_endpoint(&req).await.unwrap();
        assert!(relay1.is_some(), "initial resolution spawns a relay");
        {
            let mut inner = mgr.shared.inner.lock();
            inner.pid = Some(999999);
            inner.cdp = Some(cdp.clone());
            inner.relay = relay1;
            inner.active_proxy_sig = (sig1.0.clone(), sig1.1.clone(), sig1.2.clone(), false);
            inner.active_upstream_proxy_sig = up1.clone();
        }

        // Second request with identical upstream proxy MUST reuse existing relay without spawning a new one
        let (sig2, relay2, up2) = mgr.resolve_proxy_endpoint(&req).await.unwrap();
        assert!(
            relay2.is_none(),
            "matching upstream proxy must reuse existing relay"
        );
        assert_eq!(sig2, sig1);
        assert_eq!(up2, up1);

        // Changing upstream password MUST spawn a fresh relay
        let mut req_diff = req.clone();
        req_diff.route.password = "other".into();
        let (sig3, relay3, up3) = mgr.resolve_proxy_endpoint(&req_diff).await.unwrap();
        assert!(
            relay3.is_some(),
            "different upstream proxy must spawn a new relay"
        );
        assert_ne!(sig3, sig1);
        assert_ne!(up3, up1);

        // Clean up test state without sending signal to fake PID
        mgr.shared.inner.lock().pid = None;
        mgr.terminate_proc(None).await;
        cdp.close().await;
    }

    #[tokio::test]
    async fn cleanup_stale_proc_clears_closed_cdp_and_ephemeral_profile_before_relaunch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/stale-clean");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        cdp.close().await;

        let dir = tempfile::tempdir().unwrap();
        let ep = dir.path().join("profile-session-55555");
        fs::create_dir_all(&ep).unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp);
            inner.ephemeral_profile_dir = Some(ep.clone());
        }
        assert!(!mgr.is_running());

        mgr.cleanup_stale_proc_if_any().await;
        let inner = mgr.shared.inner.lock();
        assert!(inner.cdp.is_none());
        assert!(inner.pid.is_none());
        assert!(inner.child.is_none());
        assert!(inner.ephemeral_profile_dir.is_none());
        assert!(
            !ep.exists(),
            "stale ephemeral profile dir must be removed before relaunch"
        );
    }

    #[tokio::test]
    async fn download_will_begin_cancels_when_session_changes_during_cookie_export_and_dedups_completed()
     {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let canceled_guids = Arc::new(Mutex::new(Vec::<String>::new()));
        let cg_srv = canceled_guids.clone();
        let cookies_entered = Arc::new(Notify::new());
        let ce_srv = cookies_entered.clone();
        let release_cookies = Arc::new(Notify::new());
        let rc_srv = release_cookies.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.getCookies" {
                    ce_srv.notify_one();
                    rc_srv.notified().await;
                    let resp = json!({ "id": id, "result": { "cookies": [] } });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                } else {
                    if method == "Browser.cancelDownload"
                        && let Some(g) = req["params"]["guid"].as_str()
                    {
                        cg_srv.lock().push(g.to_string());
                    }
                    let resp = json!({ "id": id, "result": {} });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/dl-race");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.cancel_gen = 0;
            inner.targets.set_primary("MAIN-1", None);
            inner.context.orig_url = "https://1fichier.com/?abc".into();
        }

        let mgr_task = mgr.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .on_download_will_begin(&json!({
                    "guid": "G-STALE",
                    "frameId": "MAIN-1",
                    "url": "https://a-12.1fichier.com/c999",
                    "suggestedFilename": "stale.zip"
                }))
                .await;
        });

        // Wait until cookie export is in flight, then cancel (bumping session_seq & cancel_gen)
        cookies_entered.notified().await;
        mgr.cancel().await;
        release_cookies.notify_one();
        handle.await.unwrap();

        assert!(
            canceled_guids.lock().contains(&"G-STALE".to_string()),
            "stale download must be cancelled via Browser.cancelDownload"
        );
        assert!(
            !mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-STALE")
        );
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CaptureEvent::BrowserStreamStarted { .. }),
                "stale download must never emit BrowserStreamStarted"
            );
        }

        // Duplicate "completed" progress notifications must only spawn a single finalizer
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let file_p = staging.join("dup.bin");
        fs::write(&file_p, b"hello").unwrap();

        let (tx2, mut rx2) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx2);
            inner.staging_dir = staging.clone();
            inner.session_seq = 7;
            inner.live_downloads.insert(
                "G-DUP".into(),
                LiveBrowserDownload {
                    guid: "G-DUP".into(),
                    orig_url: "https://example.com/dup".into(),
                    url: "https://example.com/dup.bin".into(),
                    filename: "dup.bin".into(),
                    headers: HashMap::new(),
                    host_key: "example".into(),
                    route_id: "direct".into(),
                    part_path: file_p.clone(),
                    total_bytes: 5,
                    received_bytes: 5,
                    last_bytes: 5,
                    last_tick: Instant::now(),
                    ewma_bps: 5.0,
                    session_seq: 7,
                    cancelled: false,
                    completed: false,
                },
            );
        }
        let completed_ev = json!({
            "guid": "G-DUP",
            "state": "completed",
            "receivedBytes": 5,
            "totalBytes": 5,
            "filePath": file_p.to_string_lossy()
        });
        mgr.on_download_progress(&completed_ev).await;
        mgr.on_download_progress(&completed_ev).await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut finished_count = 0usize;
        let mut completed_count = 0usize;
        while let Ok(ev) = rx2.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamFinished { .. } => finished_count += 1,
                CaptureEvent::Completed(_) => completed_count += 1,
                _ => {}
            }
        }
        assert_eq!(
            finished_count, 1,
            "duplicate completed must emit BrowserStreamFinished once"
        );
        assert_eq!(
            completed_count, 1,
            "duplicate completed must emit Completed once"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn fetch_request_paused_in_unwrap_mode_captures_magnet_before_ssrf_block() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let failed_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let fr_srv = failed_reqs.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Fetch.failRequest"
                    && let Some(rid) = req["params"]["requestId"].as_str()
                {
                    fr_srv.lock().push(rid.to_string());
                }
                let resp = match method {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/fetch-magnet");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let magnet = "MAGNET:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=FetchMag";
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 10;
            inner.unwrap_mode = true;
            inner.context.orig_url = "https://short.example/go".into();
        }

        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "REQ-MAG-1",
                "resourceType": "Document",
                "request": { "url": magnet, "method": "GET", "headers": {} }
            }),
            None,
        )
        .await;

        assert!(failed_reqs.lock().contains(&"REQ-MAG-1".to_string()));
        let mut saw_unwrapped = false;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::UnwrappedUrl { url } = ev {
                assert_eq!(url, magnet);
                saw_unwrapped = true;
            }
        }
        assert!(
            saw_unwrapped,
            "on_fetch_request_paused in unwrap_mode must emit UnwrappedUrl for magnet: links"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn on_target_attached_and_fetch_allow_about_blank_srcdoc_and_block_dangerous_targets() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let closed_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let failed_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let continued_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let ct_srv = closed_targets.clone();
        let fr_srv = failed_reqs.clone();
        let cr_srv = continued_reqs.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                match method {
                    "Target.closeTarget" => {
                        if let Some(tid) = req["params"]["targetId"].as_str() {
                            ct_srv.lock().push(tid.to_string());
                        }
                    }
                    "Fetch.failRequest" => {
                        if let Some(rid) = req["params"]["requestId"].as_str() {
                            fr_srv.lock().push(rid.to_string());
                        }
                    }
                    "Fetch.continueRequest" => {
                        if let Some(rid) = req["params"]["requestId"].as_str() {
                            cr_srv.lock().push(rid.to_string());
                        }
                    }
                    _ => {}
                }
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/about-blank");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.targets.set_primary("MAIN-1", None);
            inner.context.orig_url = "https://host.example/file".into();
        }

        // Legitimate newly opened secondary tabs (`about:blank`, `about:srcdoc`) MUST stay alive
        // inside `grace_popup_targets` (NOT killed, and NOT prematurely elevated into
        // `allowed_page_targets` / `allowed_target_sessions` until an explicit non-blank allowed URL).
        for (tid, sid, url) in [
            ("TAB-BLANK", "SID-BLANK", "about:blank"),
            ("TAB-BLANK-UPPER", "SID-BLANK-UPPER", "ABOUT:BLANK"),
            ("TAB-SRCDOC", "SID-SRCDOC", "about:srcdoc"),
            ("TAB-SRCDOC-FRAG", "SID-SRCDOC-FRAG", "about:srcdoc#frame"),
        ] {
            mgr.on_target_attached(&json!({
                "sessionId": sid,
                "targetInfo": { "type": "page", "targetId": tid, "url": url }
            }))
            .await;
            let inner = mgr.shared.inner.lock();
            assert!(
                inner.targets.is_grace_popup(tid),
                "{url} secondary tab must route through grace_popup_targets, not be killed"
            );
            assert!(
                !inner.targets.is_allowed_page(tid),
                "{url} secondary tab must NOT be eagerly elevated into allowed_page_targets"
            );
            assert!(
                inner.targets.allowed_step_session(tid).is_none(),
                "{url} secondary tab must NOT be eagerly elevated into allowed_target_sessions"
            );
        }
        // Once an explicit non-blank allowed URL attaches, it promotes cleanly into allowed sets
        mgr.on_target_attached(&json!({
            "sessionId": "SID-BLANK",
            "targetInfo": { "type": "page", "targetId": "TAB-BLANK", "url": "https://dl.host.example/step2" }
        }))
        .await;
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.targets.is_allowed_page("TAB-BLANK"));
            assert_eq!(
                inner.targets.allowed_step_session("TAB-BLANK"),
                Some("SID-BLANK")
            );
            assert!(!inner.targets.is_grace_popup("TAB-BLANK"));
        }

        // Dangerous schemes and internal SSRF targets MUST still be killed
        for (tid, sid, url) in [
            ("TAB-DATA", "SID-DATA", "data:text/html,<script>1</script>"),
            ("TAB-BLOB", "SID-BLOB", "blob:https://host.example/abc-123"),
            ("TAB-JS", "SID-JS", "javascript:alert(1)"),
            ("TAB-LOOPBACK", "SID-LOOPBACK", "http://127.0.0.1/admin"),
        ] {
            mgr.on_target_attached(&json!({
                "sessionId": sid,
                "targetInfo": { "type": "page", "targetId": tid, "url": url }
            }))
            .await;
            assert!(
                !mgr.shared.inner.lock().targets.is_allowed_page(tid),
                "{url} must NOT be allowed"
            );
        }

        // on_fetch_request_paused must allow about:blank & about:srcdoc while blocking 127.0.0.1
        for (rid, url) in [
            ("REQ-BLANK", "about:blank"),
            ("REQ-SRCDOC", "about:srcdoc"),
            ("REQ-LOOPBACK", "http://127.0.0.1/secret"),
        ] {
            mgr.on_fetch_request_paused(
                &json!({
                    "requestId": rid,
                    "resourceType": "Document",
                    "request": { "url": url, "method": "GET", "headers": {} }
                }),
                None,
            )
            .await;
        }

        tokio::time::sleep(Duration::from_millis(80)).await;

        let closed = closed_targets.lock().clone();
        for safe_tid in [
            "TAB-BLANK",
            "TAB-BLANK-UPPER",
            "TAB-SRCDOC",
            "TAB-SRCDOC-FRAG",
        ] {
            assert!(
                !closed.contains(&safe_tid.to_string()),
                "safe blank tab {safe_tid} must NEVER be closed; closed={closed:?}"
            );
        }
        for bad_tid in ["TAB-DATA", "TAB-BLOB", "TAB-JS", "TAB-LOOPBACK"] {
            assert!(
                closed.contains(&bad_tid.to_string()),
                "dangerous target {bad_tid} must be closed via Target.closeTarget; closed={closed:?}"
            );
        }

        let failed = failed_reqs.lock().clone();
        let continued = continued_reqs.lock().clone();
        assert!(continued.contains(&"REQ-BLANK".to_string()));
        assert!(continued.contains(&"REQ-SRCDOC".to_string()));
        assert!(!failed.contains(&"REQ-BLANK".to_string()));
        assert!(!failed.contains(&"REQ-SRCDOC".to_string()));
        assert!(failed.contains(&"REQ-LOOPBACK".to_string()));

        cdp.close().await;
    }

    #[tokio::test]
    async fn finalize_completed_browser_stream_emits_nothing_after_cancel_or_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let existing_file = staging.join("ok.bin");
        fs::write(&existing_file, b"payload-bytes").unwrap();
        let missing_file = staging.join("missing.bin");

        let make_dl = |guid: &str, part_path: PathBuf| LiveBrowserDownload {
            guid: guid.into(),
            orig_url: "https://example.com/a".into(),
            url: "https://example.com/a.bin".into(),
            filename: "a.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path,
            total_bytes: 13,
            received_bytes: 13,
            last_bytes: 13,
            last_tick: Instant::now(),
            ewma_bps: 13.0,
            session_seq: 11,
            cancelled: false,
            completed: true,
        };

        // 1. After cancel() drains live_downloads, BOTH success & failure finalizers emit nothing
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let dl_ok = make_dl("G-CANCEL-OK", existing_file.clone());
        let dl_miss = make_dl("G-CANCEL-MISS", missing_file.clone());
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 11;
            inner
                .live_downloads
                .insert(dl_ok.guid.clone(), dl_ok.clone());
            inner
                .live_downloads
                .insert(dl_miss.guid.clone(), dl_miss.clone());
        }
        mgr.cancel().await;
        // Re-create existing_file (cancel unlinked it) so we specifically exercise the success branch
        fs::write(&existing_file, b"payload-bytes").unwrap();
        while rx.try_recv().is_ok() {}

        mgr.finalize_completed_browser_stream(dl_ok, staging.clone())
            .await;
        mgr.finalize_completed_browser_stream(dl_miss, staging.clone())
            .await;
        assert!(
            rx.try_recv().is_err(),
            "finalize_completed_browser_stream must emit NOTHING after cancel() drained live_downloads"
        );

        // 2. When shut_down == true, BOTH success & failure finalizers emit nothing even if entry existed
        let mgr2 = CaptureSessionManager::new();
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let dl_sd_ok = make_dl("G-SD-OK", existing_file.clone());
        let dl_sd_miss = make_dl("G-SD-MISS", missing_file.clone());
        {
            let mut inner = mgr2.shared.inner.lock();
            inner.event_tx = Some(tx2);
            inner.staging_dir = staging.clone();
            inner.session_seq = 12;
            inner.shut_down = true;
            inner
                .live_downloads
                .insert(dl_sd_ok.guid.clone(), dl_sd_ok.clone());
            inner
                .live_downloads
                .insert(dl_sd_miss.guid.clone(), dl_sd_miss.clone());
        }
        mgr2.finalize_completed_browser_stream(dl_sd_ok, staging.clone())
            .await;
        mgr2.finalize_completed_browser_stream(dl_sd_miss, staging)
            .await;
        assert!(
            rx2.try_recv().is_err(),
            "finalize_completed_browser_stream must emit NOTHING when shut_down is true"
        );
    }

    #[tokio::test]
    async fn finish_unwrap_preserves_unwrap_mode_on_blocked_url_and_rechecks_session_after_cookie_export()
     {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 5;
            inner.unwrap_mode = true;
            inner.context.orig_url = "https://short.example/go".into();
        }

        for blocked in [
            "file://attacker.com/share/a.zip",
            "ftp://evil.com/a.zip",
            "data:text/html,<a href=\"https://example.com/\">",
            "javascript://example.com/%0aalert(1)",
            "http://127.0.0.1:8080/secret",
        ] {
            mgr.finish_unwrap(blocked).await;
            assert!(
                mgr.shared.inner.lock().unwrap_mode,
                "finish_unwrap must keep unwrap_mode == true after rejecting {blocked}"
            );
            assert!(
                rx.try_recv().is_err(),
                "finish_unwrap must emit nothing after rejecting {blocked}"
            );
        }

        // Even with a loopback orig_url, file:///etc/passwd must be rejected and preserve unwrap_mode
        mgr.shared.inner.lock().context.orig_url = "http://127.0.0.1:8080/page".into();
        mgr.finish_unwrap("file:///etc/passwd").await;
        assert!(mgr.shared.inner.lock().unwrap_mode);
        assert!(rx.try_recv().is_err());

        // Restore remote origin and verify cancel() racing export_cookies_persist() suppresses UnwrappedUrl
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cookies_entered = Arc::new(Notify::new());
        let ce_srv = cookies_entered.clone();
        let release_cookies = Arc::new(Notify::new());
        let rc_srv = release_cookies.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.getCookies" {
                    ce_srv.notify_one();
                    rc_srv.notified().await;
                    let resp = json!({ "id": id, "result": { "cookies": [] } });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                } else {
                    let resp = json!({ "id": id, "result": {} });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/unwrap-race");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.context.orig_url = "https://short.example/go".into();
            inner.unwrap_mode = true;
            inner.session_seq = 6;
        }

        let mgr_task = mgr.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .finish_unwrap("https://cdn.example.com/final.zip")
                .await;
        });

        cookies_entered.notified().await;
        mgr.cancel().await;
        while rx.try_recv().is_ok() {}
        release_cookies.notify_one();
        handle.await.unwrap();

        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CaptureEvent::UnwrappedUrl { .. }),
                "stale finish_unwrap must NOT emit UnwrappedUrl after session_seq changed"
            );
        }
        cdp.close().await;
    }

    #[tokio::test]
    async fn has_active_stream_and_terminate_proc_preserve_finalizing_completed_download() {
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let done_path = staging.join("finalizing.bin");
        let partial_path = staging.join("partial.bin");
        fs::write(&done_path, b"completed-bytes").unwrap();
        fs::write(&partial_path, b"partial").unwrap();

        let dl_done = LiveBrowserDownload {
            guid: "G-FINALIZING".into(),
            orig_url: "https://example.com/done".into(),
            url: "https://example.com/done.bin".into(),
            filename: "done.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path: done_path.clone(),
            total_bytes: 15,
            received_bytes: 15,
            last_bytes: 15,
            last_tick: Instant::now(),
            ewma_bps: 15.0,
            session_seq: 20,
            cancelled: false,
            completed: true,
        };
        let dl_partial = LiveBrowserDownload {
            guid: "G-PARTIAL".into(),
            orig_url: "https://example.com/part".into(),
            url: "https://example.com/part.bin".into(),
            filename: "part.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path: partial_path.clone(),
            total_bytes: 100,
            received_bytes: 7,
            last_bytes: 7,
            last_tick: Instant::now(),
            ewma_bps: 7.0,
            session_seq: 20,
            cancelled: false,
            completed: false,
        };

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 20;
            inner
                .live_downloads
                .insert(dl_done.guid.clone(), dl_done.clone());
        }

        // Completed download still awaiting finalization MUST count as an active stream
        assert!(
            mgr.has_active_stream(),
            "has_active_stream() must remain true while a completed download is still finalizing"
        );

        // Non-forced close(false) must NOT tear down or unlink the finalizing download
        mgr.close(false).await;
        assert!(
            mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-FINALIZING")
        );
        assert!(
            done_path.is_file(),
            "close(false) must not delete finalizing file"
        );

        // terminate_proc() when !shut_down must drain/unlink incomplete entries while preserving completed ones
        mgr.shared
            .inner
            .lock()
            .live_downloads
            .insert(dl_partial.guid.clone(), dl_partial);
        mgr.terminate_proc(None).await;
        assert!(
            mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-FINALIZING"),
            "terminate_proc(!shut_down) must preserve completed download awaiting finalization"
        );
        assert!(
            !mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-PARTIAL"),
            "terminate_proc(!shut_down) must drain incomplete downloads"
        );
        assert!(
            done_path.is_file(),
            "completed staging file must remain intact on disk"
        );
        assert!(
            !partial_path.exists(),
            "incomplete staging file must be unlinked"
        );

        // Finalizer completes cleanly, emits both events, and clears has_active_stream()
        mgr.finalize_completed_browser_stream(dl_done, staging)
            .await;
        assert!(!mgr.has_active_stream());
        assert!(mgr.shared.inner.lock().live_downloads.is_empty());

        let mut saw_finished = false;
        let mut saw_completed = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamFinished { guid, .. } if guid == "G-FINALIZING" => {
                    saw_finished = true;
                }
                CaptureEvent::Completed(res) if res.filename == "done.bin" => {
                    saw_completed = true;
                }
                _ => {}
            }
        }
        assert!(saw_finished, "expected BrowserStreamFinished");
        assert!(saw_completed, "expected Completed");
    }

    #[tokio::test]
    async fn on_ws_disconnect_retains_completed_download_for_finalizer_and_fails_incomplete() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/ws-disc-race");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let done_path = staging.join("finished.bin");
        let inc_path = staging.join("incomplete.bin");
        fs::write(&done_path, b"ready-payload").unwrap();
        let expected_done_path = fs::canonicalize(&done_path).unwrap();
        fs::write(&inc_path, b"half").unwrap();

        let dl_done = LiveBrowserDownload {
            guid: "G-DONE".into(),
            orig_url: "https://example.com/finished".into(),
            url: "https://example.com/finished.bin".into(),
            filename: "finished.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path: done_path.clone(),
            total_bytes: 13,
            received_bytes: 13,
            last_bytes: 13,
            last_tick: Instant::now(),
            ewma_bps: 13.0,
            session_seq: 21,
            cancelled: false,
            completed: true,
        };
        let dl_inc = LiveBrowserDownload {
            guid: "G-INC".into(),
            orig_url: "https://example.com/inc".into(),
            url: "https://example.com/inc.bin".into(),
            filename: "inc.bin".into(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            part_path: inc_path.clone(),
            total_bytes: 1000,
            received_bytes: 4,
            last_bytes: 4,
            last_tick: Instant::now(),
            ewma_bps: 4.0,
            session_seq: 21,
            cancelled: false,
            completed: false,
        };

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 21;
            inner
                .live_downloads
                .insert(dl_done.guid.clone(), dl_done.clone());
            inner.live_downloads.insert(dl_inc.guid.clone(), dl_inc);
        }

        // Browser disconnects immediately after reporting state="completed" on G-DONE
        mgr.on_ws_disconnect(&cdp).await;

        let mut failed_guids = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::BrowserStreamFailed { guid, .. } = ev {
                failed_guids.push(guid);
            }
        }
        assert_eq!(
            failed_guids,
            vec!["G-INC".to_string()],
            "on_ws_disconnect must fail only incomplete downloads"
        );
        assert!(
            !inc_path.exists(),
            "incomplete staging file must be cleaned up"
        );
        assert!(
            done_path.is_file(),
            "completed staging file must survive on_ws_disconnect"
        );
        assert!(
            mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-DONE"),
            "completed download must remain in live_downloads for finalizer"
        );

        // Finalizer now runs after disconnect and MUST emit BrowserStreamFinished + Completed
        mgr.finalize_completed_browser_stream(dl_done, staging)
            .await;

        let mut saw_finished = false;
        let mut saw_completed = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamFinished {
                    guid, staging_path, ..
                } if guid == "G-DONE" => {
                    assert_eq!(staging_path, expected_done_path);
                    saw_finished = true;
                }
                CaptureEvent::Completed(res) if res.filename == "finished.bin" => {
                    assert_eq!(
                        res.downloaded_file.as_deref(),
                        Some(expected_done_path.as_path())
                    );
                    saw_completed = true;
                }
                CaptureEvent::BrowserStreamFailed { guid, .. } => {
                    panic!("unexpected BrowserStreamFailed for {guid}");
                }
                _ => {}
            }
        }
        assert!(
            saw_finished,
            "finalizer must emit BrowserStreamFinished after ws disconnect"
        );
        assert!(
            saw_completed,
            "finalizer must emit Completed after ws disconnect"
        );
        assert!(!mgr.has_active_stream());
    }

    #[tokio::test]
    async fn download_will_begin_cancels_when_cdp_changes_or_closes_during_cookie_export() {
        // Case 1: inner.cdp is replaced with a different live connection while session_seq & cancel_gen stay unchanged
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port1 = listener1.local_addr().unwrap().port();
        let canceled_guids = Arc::new(Mutex::new(Vec::<String>::new()));
        let cg_srv = canceled_guids.clone();
        let cookies_entered = Arc::new(Notify::new());
        let ce_srv = cookies_entered.clone();
        let release_cookies = Arc::new(Notify::new());
        let rc_srv = release_cookies.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener1.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.getCookies" {
                    ce_srv.notify_one();
                    rc_srv.notified().await;
                    let resp = json!({ "id": id, "result": { "cookies": [] } });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                } else {
                    if method == "Browser.cancelDownload"
                        && let Some(g) = req["params"]["guid"].as_str()
                    {
                        cg_srv.lock().push(g.to_string());
                    }
                    let resp = json!({ "id": id, "result": {} });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                }
            }
        });

        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener2.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let cdp1 = CdpClient::connect(
            &format!("ws://127.0.0.1:{port1}/devtools/browser/swap-1"),
            Some(port1),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let cdp2 = CdpClient::connect(
            &format!("ws://127.0.0.1:{port2}/devtools/browser/swap-2"),
            Some(port2),
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp1.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 30;
            inner.cancel_gen = 4;
            inner.targets.set_primary("MAIN-SWAP", None);
            inner.context.orig_url = "https://1fichier.com/?swap".into();
        }

        let mgr_task = mgr.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .on_download_will_begin(&json!({
                    "guid": "G-CDP-SWAP",
                    "frameId": "MAIN-SWAP",
                    "url": "https://a-12.1fichier.com/swap-file",
                    "suggestedFilename": "swap.zip"
                }))
                .await;
        });

        cookies_entered.notified().await;
        // Swap inner.cdp without touching session_seq or cancel_gen
        mgr.shared.inner.lock().cdp = Some(cdp2.clone());
        release_cookies.notify_one();
        handle.await.unwrap();

        assert!(
            canceled_guids.lock().contains(&"G-CDP-SWAP".to_string()),
            "download must be cancelled on original CDP when inner.cdp changed during cookie export"
        );
        assert!(
            !mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-CDP-SWAP"),
            "live_downloads must NOT insert download after CDP connection changed"
        );
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CaptureEvent::BrowserStreamStarted { .. }),
                "changed CDP must never emit BrowserStreamStarted"
            );
        }

        // Case 2: inner.cdp closes while export_cookies_persist() is in flight (session_seq & cancel_gen unchanged)
        let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port3 = listener3.local_addr().unwrap().port();
        let cookies_entered3 = Arc::new(Notify::new());
        let ce3 = cookies_entered3.clone();
        let release_cookies3 = Arc::new(Notify::new());
        let rc3 = release_cookies3.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener3.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Storage.getCookies" {
                    ce3.notify_one();
                    rc3.notified().await;
                    let resp = json!({ "id": id, "result": { "cookies": [] } });
                    let _ = ws.send(Message::Text(resp.to_string().into())).await;
                }
            }
        });

        let cdp3 = CdpClient::connect(
            &format!("ws://127.0.0.1:{port3}/devtools/browser/closed-3"),
            Some(port3),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp3.clone());
            inner.session_seq = 31;
            inner.cancel_gen = 5;
        }

        let mgr_task2 = mgr.clone();
        let handle2 = tokio::spawn(async move {
            mgr_task2
                .on_download_will_begin(&json!({
                    "guid": "G-CDP-CLOSED",
                    "frameId": "MAIN-SWAP",
                    "url": "https://a-12.1fichier.com/closed-file",
                    "suggestedFilename": "closed.zip"
                }))
                .await;
        });

        cookies_entered3.notified().await;
        // Close cdp3 while keeping inner.cdp = Some(cdp3) and session_seq / cancel_gen unchanged
        cdp3.close().await;
        release_cookies3.notify_one();
        handle2.await.unwrap();

        assert!(
            !mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-CDP-CLOSED"),
            "live_downloads must NOT insert download when CDP connection closed during cookie export"
        );
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CaptureEvent::BrowserStreamStarted { .. }),
                "closed CDP must never emit BrowserStreamStarted"
            );
        }

        cdp1.close().await;
        cdp2.close().await;
    }

    #[tokio::test]
    async fn finalize_completed_browser_stream_old_session_does_not_clobber_newer_session_activity()
    {
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let ok_path = staging.join("old-session-ok.bin");
        fs::write(&ok_path, b"old-session-bytes").unwrap();
        let expected_ok_path = fs::canonicalize(&ok_path).unwrap();
        let missing_path = staging.join("old-session-missing.bin");

        let make_old_dl = |guid: &str, part_path: PathBuf, session_seq: u64| LiveBrowserDownload {
            guid: guid.into(),
            orig_url: "https://old.example/file".into(),
            url: "https://old.example/file.bin".into(),
            filename: "old.bin".into(),
            headers: HashMap::new(),
            host_key: "old".into(),
            route_id: "direct".into(),
            part_path,
            total_bytes: 17,
            received_bytes: 17,
            last_bytes: 17,
            last_tick: Instant::now(),
            ewma_bps: 17.0,
            session_seq,
            cancelled: false,
            completed: true,
        };

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let dl_ok = make_old_dl("G-OLD-OK", ok_path.clone(), 1);
        let dl_miss = make_old_dl("G-OLD-MISS", missing_path, 1);
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            // Newer capture session (seq 2) is already active
            inner.session_seq = 2;
            inner
                .live_downloads
                .insert(dl_ok.guid.clone(), dl_ok.clone());
        }
        mgr.emit_activity(
            true,
            "human_gate",
            "https://newer.example/challenge",
            0,
            0,
            Some(true),
        );
        while rx.try_recv().is_ok() {}

        // 1. Success branch for older session (seq 1) must NOT emit idle activity or clobber seq 2 banner
        mgr.finalize_completed_browser_stream(dl_ok, staging.clone())
            .await;

        let mut saw_finished = false;
        let mut saw_completed = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamFinished {
                    guid, staging_path, ..
                } if guid == "G-OLD-OK" => {
                    assert_eq!(staging_path, expected_ok_path);
                    saw_finished = true;
                }
                CaptureEvent::Completed(res) if res.filename == "old.bin" => {
                    assert_eq!(
                        res.downloaded_file.as_deref(),
                        Some(expected_ok_path.as_path())
                    );
                    saw_completed = true;
                }
                CaptureEvent::Activity(act) => {
                    panic!(
                        "older session finalizer must NOT emit Activity({act:?}) for newer session"
                    );
                }
                _ => {}
            }
        }
        assert!(saw_finished);
        assert!(saw_completed);
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "human_gate");
            assert_eq!(inner.last_activity.host, "newer.example");
        }

        // 2. Missing-file failure branch for older session (seq 1) must ALSO preserve seq 2 activity
        mgr.shared
            .inner
            .lock()
            .live_downloads
            .insert(dl_miss.guid.clone(), dl_miss.clone());
        mgr.finalize_completed_browser_stream(dl_miss, staging.clone())
            .await;

        let mut saw_failed = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamFailed { guid, .. } if guid == "G-OLD-MISS" => {
                    saw_failed = true;
                }
                CaptureEvent::Activity(act) => {
                    panic!(
                        "older session missing-file finalizer must NOT emit Activity({act:?}) for newer session"
                    );
                }
                _ => {}
            }
        }
        assert!(saw_failed);
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "human_gate");
        }

        // 3. Sanity: finalizing a download belonging to the CURRENT session (seq 2) DOES emit idle
        let dl_cur = make_old_dl("G-CUR-OK", ok_path, 2);
        mgr.shared
            .inner
            .lock()
            .live_downloads
            .insert(dl_cur.guid.clone(), dl_cur.clone());
        mgr.finalize_completed_browser_stream(dl_cur, staging).await;

        let mut saw_idle = false;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::Activity(act) = ev
                && !act.active
                && act.state == "idle"
            {
                saw_idle = true;
            }
        }
        assert!(
            saw_idle,
            "current-session finalizer must still emit idle when no streams remain"
        );
    }

    #[tokio::test]
    async fn stale_on_ws_disconnect_and_terminate_proc_leave_booting_session_untouched_when_cdp_none()
     {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/stale-session-1");
        let old_cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        old_cdp.close().await;

        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let s2_part = staging.join("session2.part");
        fs::write(&s2_part, b"in-flight").unwrap();

        let relay =
            LocalSocksHttpRelay::start("127.0.0.1".into(), 9, "s2-user".into(), "s2-pass".into())
                .await
                .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            // Session 2 is booting: inner.cdp is still None, while relay/auth/visibility/activity are live
            inner.cdp = None;
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 2;
            inner.relay = Some(relay);
            inner.active_upstream_proxy_sig = Some("upstream-sig-s2".into());
            inner.proxy_auth = ("proxy-u".into(), "proxy-p".into());
            inner.window_hidden = true;
            inner.headless_mode = true;
            inner.live_downloads.insert(
                "G-S2".into(),
                LiveBrowserDownload {
                    guid: "G-S2".into(),
                    orig_url: "https://session2.example/file".into(),
                    url: "https://session2.example/file.bin".into(),
                    filename: "file.bin".into(),
                    headers: HashMap::new(),
                    host_key: "session2".into(),
                    route_id: "socks-s2".into(),
                    part_path: s2_part.clone(),
                    total_bytes: 100,
                    received_bytes: 9,
                    last_bytes: 9,
                    last_tick: Instant::now(),
                    ewma_bps: 9.0,
                    session_seq: 2,
                    cancelled: false,
                    completed: false,
                },
            );
        }
        mgr.emit_activity(
            true,
            "probing",
            "https://session2.example/file",
            0,
            0,
            Some(false),
        );
        while rx.try_recv().is_ok() {}

        let assert_session2_intact = |stage: &str| {
            let inner = mgr.shared.inner.lock();
            assert!(inner.cdp.is_none(), "{stage}: cdp must remain None");
            assert!(
                inner.relay.is_some(),
                "{stage}: live relay must stay intact"
            );
            assert_eq!(
                inner.active_upstream_proxy_sig.as_deref(),
                Some("upstream-sig-s2"),
                "{stage}: upstream proxy sig must stay intact"
            );
            assert_eq!(
                inner.proxy_auth,
                ("proxy-u".to_string(), "proxy-p".to_string()),
                "{stage}: proxy_auth must stay intact"
            );
            assert!(inner.window_hidden, "{stage}: window_hidden must stay true");
            assert!(inner.headless_mode, "{stage}: headless_mode must stay true");
            assert!(
                inner.last_activity.active,
                "{stage}: last_activity must stay active"
            );
            assert_eq!(inner.last_activity.state, "probing");
            assert_eq!(inner.last_activity.host, "session2.example");
            assert!(
                inner.live_downloads.contains_key("G-S2"),
                "{stage}: live_downloads must stay intact"
            );
            assert!(s2_part.is_file(), "{stage}: staging file must stay on disk");
        };

        // 1. Stale Session 1 on_ws_disconnect while Session 2 is booting (inner.cdp == None)
        mgr.on_ws_disconnect(&old_cdp).await;
        assert!(
            rx.try_recv().is_err(),
            "stale on_ws_disconnect must emit NO events while inner.cdp is None"
        );
        assert_session2_intact("after stale on_ws_disconnect");

        // 2. Direct stale terminate_proc(Some(&old_cdp)) while inner.cdp == None
        mgr.terminate_proc(Some(&old_cdp)).await;
        assert!(
            rx.try_recv().is_err(),
            "stale terminate_proc(Some(&old_cdp)) must emit NO events while inner.cdp is None"
        );
        assert_session2_intact("after stale terminate_proc");

        // Clean up relay & test state
        mgr.terminate_proc(None).await;
    }

    #[tokio::test]
    async fn resolve_proxy_endpoint_maps_socks4_and_socks4a_to_socks4() {
        let mgr = CaptureSessionManager::new();
        for (scheme, host, port, expected_server) in [
            ("socks4", "127.0.0.1", 1080, "socks4://127.0.0.1:1080"),
            ("socks4a", "127.0.0.1", 1080, "socks4://127.0.0.1:1080"),
            ("SOCKS4A", "::1", 1080, "socks4://[::1]:1080"),
            ("socks5", "127.0.0.1", 1080, "socks5://127.0.0.1:1080"),
            ("https", "127.0.0.1", 8443, "https://127.0.0.1:8443"),
            ("http", "127.0.0.1", 8080, "http://127.0.0.1:8080"),
        ] {
            let mut req = CaptureSessionRequest::new("https://example.com/file.bin");
            req.route = RouteSpec {
                route_id: format!("route-{scheme}"),
                label: scheme.into(),
                proxy_url: Some(format!("{scheme}://{host}:{port}")),
                redacted_url: format!("{scheme}://{host}:{port}"),
                is_direct: false,
                scheme: scheme.into(),
                host: host.into(),
                port,
                username: String::new(),
                password: String::new(),
                local_address: None,
            };
            let (sig, relay, upstream_sig) = mgr.resolve_proxy_endpoint(&req).await.unwrap();
            assert_eq!(
                sig.0, expected_server,
                "scheme={scheme} must map to {expected_server}, got {}",
                sig.0
            );
            assert!(relay.is_none());
            assert!(upstream_sig.is_none());
        }
    }

    #[tokio::test]
    async fn resolve_proxy_endpoint_recovers_proxy_url_fails_closed_and_strips_ipv6_brackets() {
        let mgr = CaptureSessionManager::new();

        // (a) !is_direct with port == 0 and valid http://proxy.example:80 proxy_url recovers cleanly
        let mut req_recover = CaptureSessionRequest::new("https://example.com/file.bin");
        req_recover.route = RouteSpec {
            route_id: "proxy-default-port".into(),
            label: "proxy.example:0".into(),
            proxy_url: Some("http://u%3A1:p%402@proxy.example:80".into()),
            redacted_url: "http://proxy.example:80".into(),
            is_direct: false,
            scheme: "http".into(),
            host: "proxy.example".into(),
            port: 0,
            username: String::new(),
            password: String::new(),
            local_address: None,
        };
        let (sig, relay, upstream_sig) = mgr.resolve_proxy_endpoint(&req_recover).await.unwrap();
        assert_eq!(sig.0, "http://proxy.example:80");
        assert_eq!(sig.1, "u:1");
        assert_eq!(sig.2, "p@2");
        assert!(relay.is_none());
        assert!(upstream_sig.is_none());

        // (a2) !is_direct with empty host/port/scheme recovers from normalized default-port URL too
        let mut req_recover_https = CaptureSessionRequest::new("https://example.com/file.bin");
        req_recover_https.route = RouteSpec {
            route_id: "proxy-https-default".into(),
            label: "proxy".into(),
            proxy_url: Some("https://proxy.example/".into()),
            redacted_url: "https://proxy.example/".into(),
            is_direct: false,
            scheme: String::new(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            local_address: None,
        };
        let (sig_https, _, _) = mgr
            .resolve_proxy_endpoint(&req_recover_https)
            .await
            .unwrap();
        assert_eq!(sig_https.0, "https://proxy.example:443");

        // (b) !is_direct with missing host/port and no/invalid proxy_url MUST fail closed (never direct!)
        for bad_proxy_url in [
            None,
            Some(""),
            Some("://not-a-url"),
            Some("ftp://proxy.example:21"),
            Some("http://proxy.example:0"),
            Some("socks5h://proxy.example"),
        ] {
            let mut req_bad = CaptureSessionRequest::new("https://example.com/file.bin");
            req_bad.route = RouteSpec {
                route_id: "proxy-broken".into(),
                label: "broken".into(),
                proxy_url: bad_proxy_url.map(str::to_string),
                redacted_url: String::new(),
                is_direct: false,
                scheme: "http".into(),
                host: String::new(),
                port: 0,
                username: String::new(),
                password: String::new(),
                local_address: None,
            };
            let Err(err) = mgr.resolve_proxy_endpoint(&req_bad).await else {
                panic!("expected fail-closed error for proxy_url={bad_proxy_url:?}");
            };
            assert!(
                matches!(err, CaptureError::Other(ref msg) if msg.contains("refusing direct fallback")),
                "expected fail-closed error for proxy_url={bad_proxy_url:?}, got {err:?}"
            );
        }

        // (c1) Bracketed IPv6 host without auth produces single-bracketed --proxy-server
        let mut req_v6 = CaptureSessionRequest::new("https://example.com/file.bin");
        req_v6.route = RouteSpec {
            route_id: "proxy-v6".into(),
            label: "[::1]:9050".into(),
            proxy_url: Some("socks5h://[::1]:9050".into()),
            redacted_url: "socks5h://[::1]:9050".into(),
            is_direct: false,
            scheme: "socks5h".into(),
            host: "[::1]".into(),
            port: 9050,
            username: String::new(),
            password: String::new(),
            local_address: None,
        };
        let (sig_v6, relay_v6, upstream_v6) = mgr.resolve_proxy_endpoint(&req_v6).await.unwrap();
        assert_eq!(sig_v6.0, "socks5://[::1]:9050");
        assert!(relay_v6.is_none());
        assert!(upstream_v6.is_none());

        // (c2) Bracketed IPv6 host with SOCKS5 auth strips brackets before LocalSocksHttpRelay::start
        let mut req_v6_auth = CaptureSessionRequest::new("https://example.com/file.bin");
        req_v6_auth.route = RouteSpec {
            route_id: "proxy-v6-auth".into(),
            label: "[::1]:9050".into(),
            proxy_url: Some("socks5h://u:p@[::1]:9050".into()),
            redacted_url: "socks5h://[::1]:9050".into(),
            is_direct: false,
            scheme: "socks5h".into(),
            host: "[::1]".into(),
            port: 9050,
            username: "u".into(),
            password: "p".into(),
            local_address: None,
        };
        let (sig_v6_auth, relay_v6_auth, upstream_v6_auth) =
            mgr.resolve_proxy_endpoint(&req_v6_auth).await.unwrap();
        assert!(sig_v6_auth.0.starts_with("http://127.0.0.1:"));
        assert!(relay_v6_auth.is_some());
        assert_eq!(
            upstream_v6_auth.as_deref(),
            Some(upstream_socks_relay_sig("::1", 9050, "u", "p").as_str()),
            "LocalSocksHttpRelay must receive unbracketed IPv6 host"
        );
        drop(relay_v6_auth);
    }

    #[tokio::test]
    async fn stale_promote_headless_to_visible_never_clobbers_newer_session_activity() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cookies_entered = Arc::new(Notify::new());
        let release_cookies = Arc::new(Notify::new());
        let ce = cookies_entered.clone();
        let rc = release_cookies.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                if let Ok(req) = serde_json::from_str::<Value>(&txt) {
                    let id = req.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    if method == "Storage.getCookies" {
                        ce.notify_one();
                        rc.notified().await;
                        let resp = json!({ "id": id, "result": { "cookies": [] } });
                        let _ = ws.send(Message::Text(resp.to_string().into())).await;
                        continue;
                    }
                    let resp = json!({ "id": id, "result": {} });
                    let _ = ws.send(Message::Text(resp.to_string().into())).await;
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/promote-race");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx1);
            inner.session_seq = 1;
            inner.cancel_gen = 0;
            inner.headless_mode = true;
            inner.window_hidden = true;
            inner.current_url = "https://old.example/file".into();
            inner.context.orig_url = "https://old.example/file".into();
            inner.active_request = Some(CaptureSessionRequest::new("https://old.example/file"));
        }

        let mgr_promote = mgr.clone();
        let promote_task =
            tokio::spawn(
                async move { mgr_promote.promote_headless_to_visible("human_gate").await },
            );

        // Wait until stale promotion (seq 1) is paused inside export_cookies_persist()
        cookies_entered.notified().await;
        assert_eq!(mgr.shared.inner.lock().promoting_headless_seq, Some(1));

        // Concurrent promotion for the same session_seq must deduplicate and return false immediately
        assert!(!mgr.promote_headless_to_visible("human_gate").await);

        // Supersede Session 1 with an active Session 2 (bumping session_seq & swapping event_tx)
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.session_seq = 2;
            inner.promoting_headless_seq = None;
            inner.headless_mode = false;
            inner.window_hidden = false;
            inner.event_tx = Some(tx2);
            inner.current_url = "https://newer.example/challenge".into();
            inner.context.orig_url = "https://newer.example/challenge".into();
            inner.active_request = Some(CaptureSessionRequest::new(
                "https://newer.example/challenge",
            ));
        }
        mgr.emit_activity(
            true,
            "human_gate",
            "https://newer.example/challenge",
            0,
            0,
            Some(true),
        );
        while rx2.try_recv().is_ok() {}
        while rx1.try_recv().is_ok() {}

        // Resume stale Session 1 promotion; it must observe !still_same, return false,
        // and NEVER clobber Session 2's active last_activity or emit idle on tx2.
        release_cookies.notify_one();
        let promoted = promote_task.await.unwrap();
        assert!(!promoted);

        if let Ok(ev) = rx2.try_recv() {
            panic!(
                "stale promote_headless_to_visible must NOT emit {ev:?} onto newer session channel"
            );
        }
        {
            let inner = mgr.shared.inner.lock();
            assert!(
                inner.last_activity.active,
                "newer session last_activity must remain active"
            );
            assert_eq!(inner.last_activity.state, "human_gate");
            assert_eq!(inner.last_activity.host, "newer.example");
            assert_eq!(inner.promoting_headless_seq, None);
        }

        // Case 2: cancel() must clear promoting_headless_seq alongside advancing session_seq.
        {
            let mut inner = mgr.shared.inner.lock();
            inner.promoting_headless_seq = Some(inner.session_seq);
            inner.cdp = None;
        }
        let seq_after_cancel = mgr.cancel().await;
        assert_eq!(seq_after_cancel, 3);
        assert_eq!(mgr.shared.inner.lock().promoting_headless_seq, None);
        while rx2.try_recv().is_ok() {}

        // Case 3: Stale promoting_headless_seq from an older seq must NOT suppress terminate_proc idle for current seq,
        // whereas matching promoting_headless_seq == Some(session_seq) MUST suppress terminate_proc idle.
        {
            let mut inner = mgr.shared.inner.lock();
            inner.promoting_headless_seq = Some(seq_after_cancel);
            inner.cdp = None;
        }
        mgr.terminate_proc(None).await;
        assert!(
            rx2.try_recv().is_err(),
            "terminate_proc must suppress idle when promoting_headless_seq matches session_seq"
        );
        {
            let mut inner = mgr.shared.inner.lock();
            inner.promoting_headless_seq = Some(seq_after_cancel - 1); // stale seq != session_seq
        }
        mgr.terminate_proc(None).await;
        let mut saw_idle_mismatch = false;
        while let Ok(ev) = rx2.try_recv() {
            if let CaptureEvent::Activity(act) = ev
                && !act.active
                && act.state == "idle"
            {
                saw_idle_mismatch = true;
            }
        }
        assert!(
            saw_idle_mismatch,
            "terminate_proc must emit idle when promoting_headless_seq belongs to an older session_seq"
        );

        // Case 4: A genuine same-session failure in open_url_internal (non-Cancelled, non-ShutDown)
        // MUST emit idle and clear promoting_headless_seq.
        let (tx3, mut rx3) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = None;
            inner.event_tx = Some(tx3);
            inner.session_seq = 4;
            inner.cancel_gen = 1;
            inner.promoting_headless_seq = None;
            inner.headless_mode = true;
            inner.window_hidden = true;
            // Disallowed scheme causes open_url_internal to fail with CaptureError::InvalidUrl
            // without spawning Chromium or bumping session_seq.
            inner.current_url = "ftp://blocked.example/file.bin".into();
            inner.context.orig_url = "ftp://blocked.example/file.bin".into();
            inner.active_request =
                Some(CaptureSessionRequest::new("ftp://blocked.example/file.bin"));
        }
        mgr.emit_activity(
            true,
            "probing",
            "https://valid.example/file",
            0,
            0,
            Some(false),
        );
        while rx3.try_recv().is_ok() {}

        let promoted_fail = mgr.promote_headless_to_visible("human_gate").await;
        assert!(!promoted_fail);
        let mut saw_idle_fail = false;
        while let Ok(ev) = rx3.try_recv() {
            if let CaptureEvent::Activity(act) = ev
                && !act.active
                && act.state == "idle"
            {
                saw_idle_fail = true;
            }
        }
        assert!(
            saw_idle_fail,
            "same-session promotion failure must emit idle"
        );
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "idle");
            assert_eq!(inner.promoting_headless_seq, None);
        }

        cdp.close().await;
    }

    #[tokio::test]
    async fn pre_spawn_errors_in_open_url_reset_last_activity_to_idle() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = CaptureSessionManager::new();

        // 1. Pre-spawn NoBrowserAvailable (empty command) AFTER emit_activity(true, "probing", ...)
        // must reset last_activity to idle and emit an idle CaptureEvent::Activity.
        let (tx1, mut rx1) = mpsc::unbounded_channel();
        let req1 = CaptureSessionRequest::new("https://example.com/file.bin");
        let empty_cmd_spec = CaptureBrowserSpec {
            id: "test-empty".into(),
            name: "Test Empty Browser".into(),
            short_name: "TestBrowser".into(),
            kind: CaptureBrowserKind::Native,
            available: true,
            path: String::new(),
            command: Vec::new(),
            flatpak_id: String::new(),
            recommended: false,
            active: true,
            note: String::new(),
        };
        let res1 = mgr
            .open_url_with_spec(
                req1,
                tx1,
                OpenUrlLaunchSpec {
                    my_cancel_gen: 0,
                    expected_session_seq: None,
                    initial_state: "probing",
                    browser_spec: empty_cmd_spec.clone(),
                    capture_root_override: Some(dir.path().to_path_buf()),
                    navigate_url_override: None,
                    seed_cookies: Vec::new(),
                },
            )
            .await;
        assert!(
            matches!(res1, Err(CaptureError::NoBrowserAvailable)),
            "expected NoBrowserAvailable for empty command spec, got {res1:?}"
        );
        let mut acts1 = Vec::new();
        while let Ok(ev) = rx1.try_recv() {
            if let CaptureEvent::Activity(act) = ev {
                acts1.push(act);
            }
        }
        assert!(
            acts1.iter().any(|a| a.active && a.state == "probing"),
            "expected initial active probing activity before pre-spawn error: {acts1:?}"
        );
        let last1 = acts1.last().expect("must emit trailing idle activity");
        assert!(!last1.active && last1.state == "idle" && !last1.browser_visible);
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "idle");
        }

        // 2. Pre-spawn resolve_proxy_endpoint fail-closed error on invalid non-direct proxy route
        // during headless promotion leaves last_activity idle and emits idle activity.
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let mut bad_proxy_req = CaptureSessionRequest::new("https://example.com/file.bin");
        bad_proxy_req.route = RouteSpec {
            route_id: "broken-proxy".into(),
            label: "broken".into(),
            proxy_url: None,
            redacted_url: String::new(),
            is_direct: false,
            scheme: "http".into(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            local_address: None,
        };
        let res2 = mgr
            .open_url_with_spec(
                bad_proxy_req.clone(),
                tx2.clone(),
                OpenUrlLaunchSpec {
                    my_cancel_gen: 0,
                    expected_session_seq: None,
                    initial_state: "probing",
                    browser_spec: empty_cmd_spec,
                    capture_root_override: Some(dir.path().to_path_buf()),
                    navigate_url_override: None,
                    seed_cookies: Vec::new(),
                },
            )
            .await;
        assert!(
            matches!(res2, Err(CaptureError::Other(ref msg)) if msg.contains("refusing direct fallback")),
            "expected fail-closed proxy error, got {res2:?}"
        );
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = None;
            inner.event_tx = Some(tx2);
            inner.session_seq = 10;
            inner.cancel_gen = 2;
            inner.promoting_headless_seq = None;
            inner.headless_mode = true;
            inner.window_hidden = true;
            inner.current_url = "https://example.com/file.bin".into();
            inner.context.orig_url = "https://example.com/file.bin".into();
            inner.active_request = Some(bad_proxy_req);
        }
        mgr.emit_activity(
            true,
            "probing",
            "https://example.com/file.bin",
            0,
            0,
            Some(false),
        );
        while rx2.try_recv().is_ok() {}
        assert!(!mgr.promote_headless_to_visible("human_gate").await);
        let mut saw_idle2 = false;
        while let Ok(ev) = rx2.try_recv() {
            if let CaptureEvent::Activity(act) = ev
                && !act.active
                && act.state == "idle"
            {
                saw_idle2 = true;
            }
        }
        assert!(saw_idle2, "failed proxy pre-spawn promotion must emit idle");
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "idle");
        }

        // 3. emit_idle_if_still_active_session only emits when !shut_down && session_seq & cancel_gen match.
        let (tx3, mut rx3) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx3);
            inner.session_seq = 20;
            inner.cancel_gen = 5;
            inner.shut_down = false;
        }
        mgr.emit_activity(
            true,
            "probing",
            "https://active.example/file",
            0,
            0,
            Some(true),
        );
        while rx3.try_recv().is_ok() {}

        // Stale session_seq or cancel_gen must NOT clobber active session
        mgr.emit_idle_if_still_active_session(19, 5);
        mgr.emit_idle_if_still_active_session(20, 4);
        assert!(rx3.try_recv().is_err());
        assert!(mgr.shared.inner.lock().last_activity.active);

        // Shut-down manager must NOT emit idle
        mgr.shared.inner.lock().shut_down = true;
        mgr.emit_idle_if_still_active_session(20, 5);
        assert!(rx3.try_recv().is_err());
        assert!(mgr.shared.inner.lock().last_activity.active);

        // Exact matching active session emits idle and clears last_activity
        mgr.shared.inner.lock().shut_down = false;
        mgr.emit_idle_if_still_active_session(20, 5);
        let ev3 = rx3.try_recv().expect("matching session must emit idle");
        assert!(matches!(ev3, CaptureEvent::Activity(ref a) if !a.active && a.state == "idle"));
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.last_activity.active);
            assert_eq!(inner.last_activity.state, "idle");
        }
    }

    #[test]
    fn resolve_headless_resume_url_falls_back_on_error_non_http_and_ssrf() {
        let orig = "https://filehost.example/dl/12345";

        // Valid intermediate challenge URL is preserved
        assert_eq!(
            resolve_headless_resume_url(orig, "https://challenges.cloudflare.com/turnstile/step"),
            "https://challenges.cloudflare.com/turnstile/step"
        );
        // Same-origin/redirect HTTPS URL is preserved
        assert_eq!(
            resolve_headless_resume_url(orig, "https://cdn.filehost.example/step2"),
            "https://cdn.filehost.example/step2"
        );

        // Non-HTTP error pages, special schemes, empty URLs, and internal SSRF targets fall back to orig_url
        for bad_cur in [
            "chrome-error://chromewebdata/",
            "about:blank",
            "data:text/html,<h1>err</h1>",
            "blob:https://filehost.example/uuid",
            "http://127.0.0.1:9222/json",
            "http://[::1]:8080/admin",
            "file:///etc/passwd",
            "",
            "   ",
        ] {
            assert_eq!(
                resolve_headless_resume_url(orig, bad_cur),
                orig,
                "expected fallback to orig_url for current_url={bad_cur}"
            );
        }

        // Explicitly internal orig_url allows internal resume URL
        let local_orig = "http://127.0.0.1:8080/start";
        assert_eq!(
            resolve_headless_resume_url(local_orig, "http://127.0.0.1:8080/step2"),
            "http://127.0.0.1:8080/step2"
        );
    }

    #[tokio::test]
    async fn open_url_with_navigate_override_pins_orig_url_and_navigates_to_resume_url() {
        use futures::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message;

        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let navigated_urls = Arc::new(Mutex::new(Vec::<String>::new()));
        let nav_srv = navigated_urls.clone();

        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                return;
            };
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(v) = serde_json::from_str::<Value>(txt.as_str()) else {
                    continue;
                };
                let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                let method = v.get("method").and_then(|x| x.as_str()).unwrap_or("");
                if method == "Page.navigate"
                    && let Some(u) = v.pointer("/params/url").and_then(|x| x.as_str())
                {
                    nav_srv.lock().push(u.to_string());
                }
                let result = match method {
                    "Page.addScriptToEvaluateOnNewDocument" => json!({ "identifier": "1" }),
                    "Browser.getWindowForTarget" => json!({ "windowId": 1 }),
                    _ => json!({}),
                };
                let resp = json!({ "id": id, "result": result });
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/nav-override");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.pid = Some(999_999);
            inner.cdp = Some(cdp.clone());
            inner.headless_mode = false;
            let (tok, _) = inner.targets.begin_primary_bind("T1").unwrap();
            inner.targets.finish_primary_bind("T1", "S1".into(), tok);
        }

        let orig = "https://filehost.example/file/abc";
        let challenge = "https://challenges.cloudflare.com/turnstile/resume";
        let mut req = CaptureSessionRequest::new(orig);
        req.hidden_first = false;
        req.auto_advance = false;

        let dummy_spec = CaptureBrowserSpec {
            id: "test-chrome".into(),
            name: "Test Chrome".into(),
            short_name: "Chrome".into(),
            kind: CaptureBrowserKind::Native,
            available: true,
            path: "/usr/bin/true".into(),
            command: vec!["/usr/bin/true".into()],
            flatpak_id: String::new(),
            recommended: false,
            active: true,
            note: String::new(),
        };

        let (tx, _rx) = mpsc::unbounded_channel();
        mgr.open_url_with_spec(
            req,
            tx,
            OpenUrlLaunchSpec {
                my_cancel_gen: 0,
                expected_session_seq: None,
                initial_state: "human_gate",
                browser_spec: dummy_spec.clone(),
                capture_root_override: Some(dir.path().to_path_buf()),
                navigate_url_override: Some(challenge.into()),
                seed_cookies: Vec::new(),
            },
        )
        .await
        .unwrap();

        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(
                inner.context.orig_url, orig,
                "orig_url must remain pinned to user's original URL"
            );
            assert_eq!(
                inner.active_request.as_ref().map(|r| r.url.as_str()),
                Some(orig),
                "active_request.url must remain pinned to user's original URL"
            );
            assert_eq!(
                inner.current_url, challenge,
                "current_url should track intermediate challenge resume URL"
            );
        }
        assert_eq!(
            navigated_urls.lock().as_slice(),
            &[challenge.to_string()],
            "visible tab must navigate to the validated resume URL"
        );

        // Also verify an unsafe chrome-error:// or internal SSRF override falls back to orig_url
        navigated_urls.lock().clear();
        let mut req2 = CaptureSessionRequest::new(orig);
        req2.hidden_first = false;
        req2.auto_advance = false;
        let (tx2, _rx2) = mpsc::unbounded_channel();
        mgr.open_url_with_spec(
            req2,
            tx2,
            OpenUrlLaunchSpec {
                my_cancel_gen: 0,
                expected_session_seq: None,
                initial_state: "human_gate",
                browser_spec: dummy_spec,
                capture_root_override: Some(dir.path().to_path_buf()),
                navigate_url_override: Some("chrome-error://chromewebdata/".into()),
                seed_cookies: Vec::new(),
            },
        )
        .await
        .unwrap();
        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(inner.context.orig_url, orig);
            assert_eq!(inner.current_url, orig);
        }
        assert_eq!(navigated_urls.lock().as_slice(), &[orig.to_string()]);

        mgr.shared.inner.lock().pid = None;
        cdp.close().await;
    }

    #[tokio::test]
    async fn configure_target_session_reads_navigator_languages_in_isolated_world() {
        use futures::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_lang_eval_ctx = Arc::new(Mutex::new(Vec::<Option<i64>>::new()));
        let seen_srv = seen_lang_eval_ctx.clone();

        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                return;
            };
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(v) = serde_json::from_str::<Value>(txt.as_str()) else {
                    continue;
                };
                let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                let method = v.get("method").and_then(|x| x.as_str()).unwrap_or("");
                let result = match method {
                    "Page.getFrameTree" => json!({ "frameTree": { "frame": { "id": "F1" } } }),
                    "Page.createIsolatedWorld" => json!({ "executionContextId": 77 }),
                    "Page.addScriptToEvaluateOnNewDocument" => json!({ "identifier": "1" }),
                    "Runtime.evaluate" => {
                        let expr = v
                            .pointer("/params/expression")
                            .and_then(|x| x.as_str())
                            .unwrap_or("");
                        if expr.contains("navigator.languages") {
                            let ctx_id = v.pointer("/params/contextId").and_then(|x| x.as_i64());
                            seen_srv.lock().push(ctx_id);
                            json!({ "result": { "type": "string", "value": "de-DE,en-US" } })
                        } else {
                            json!({ "result": { "type": "undefined" } })
                        }
                    }
                    _ => json!({}),
                };
                let resp = json!({ "id": id, "result": result });
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/lang-iso");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let mgr = CaptureSessionManager::new();
        mgr.configure_target_session(&cdp, "S1").await;

        assert_eq!(
            seen_lang_eval_ctx.lock().as_slice(),
            &[Some(77)],
            "navigator.languages MUST be evaluated in isolated world contextId, NEVER Main World (None)"
        );
        assert_eq!(
            mgr.shared.inner.lock().accept_language,
            "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"
        );
        cdp.close().await;
    }

    #[test]
    fn extract_eval_string_result_rejects_exception_details_and_non_strings() {
        // Uncaught ReferenceError with exceptionDetails MUST be rejected (never treated as eval_ok)
        let exc_res = json!({
            "result": {
                "type": "object",
                "subtype": "error",
                "description": "ReferenceError: tag is not defined"
            },
            "exceptionDetails": {
                "text": "Uncaught ReferenceError: tag is not defined"
            }
        });
        assert_eq!(extract_eval_string_result(&exc_res), None);

        // Even if a result/value string were somehow present alongside exceptionDetails, reject it
        let exc_with_str = json!({
            "result": { "type": "string", "value": "{\"state\":\"idle\"}" },
            "exceptionDetails": { "text": "Uncaught Error" }
        });
        assert_eq!(extract_eval_string_result(&exc_with_str), None);

        // Non-string / undefined result without exceptionDetails MUST return None
        let undef_res = json!({ "result": { "type": "undefined" } });
        assert_eq!(extract_eval_string_result(&undef_res), None);

        let num_res = json!({ "result": { "type": "number", "value": 42 } });
        assert_eq!(extract_eval_string_result(&num_res), None);

        // Clean string result without exceptionDetails MUST succeed
        let ok_res =
            json!({ "result": { "type": "string", "value": "{\"state\":\"already_clicked\"}" } });
        assert_eq!(
            extract_eval_string_result(&ok_res),
            Some("{\"state\":\"already_clicked\"}")
        );
    }

    #[tokio::test]
    async fn on_fetch_request_paused_guards_ping_ssrf_and_ads_without_mutating_state() {
        use futures::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let failed_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let continued_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let fr_srv = failed_reqs.clone();
        let cr_srv = continued_reqs.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                match method {
                    "Fetch.failRequest" => {
                        if let Some(rid) = req["params"]["requestId"].as_str() {
                            fr_srv.lock().push(rid.to_string());
                        }
                    }
                    "Fetch.continueRequest" => {
                        if let Some(rid) = req["params"]["requestId"].as_str() {
                            cr_srv.lock().push(rid.to_string());
                        }
                    }
                    _ => {}
                }
                let resp = json!({ "id": id, "result": {} });
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/ping-ssrf");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 11;
            inner.unwrap_mode = true;
            inner.context.orig_url = "https://host.example/file/123".into();
        }

        // Internal SSRF targets, non-http(s) magnet/file pings, and ad trackers MUST be aborted
        for (rid, url) in [
            ("PING-LOOPBACK", "http://127.0.0.1:8080/internal"),
            ("PING-IMDS", "http://169.254.169.254/latest/meta-data/"),
            ("PING-AD", "https://popads.net/track"),
            (
                "PING-MAGNET",
                "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
            ),
            ("PING-BLANK", "about:blank"),
        ] {
            mgr.on_fetch_request_paused(
                &json!({
                    "requestId": rid,
                    "resourceType": "Ping",
                    "request": {
                        "url": url,
                        "method": "POST",
                        "headers": { "Content-Type": "text/ping" }
                    }
                }),
                None,
            )
            .await;
        }

        // Benign same-origin Ping POST MUST continue WITHOUT mutating POST/navigation/download state
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "PING-SAFE",
                "resourceType": "Ping",
                "request": {
                    "url": "https://host.example/telemetry",
                    "method": "POST",
                    "headers": { "Content-Type": "text/ping", "Accept-Language": "fr-FR" }
                }
            }),
            None,
        )
        .await;

        tokio::time::sleep(Duration::from_millis(80)).await;

        let failed = failed_reqs.lock().clone();
        let continued = continued_reqs.lock().clone();
        for bad in [
            "PING-LOOPBACK",
            "PING-IMDS",
            "PING-AD",
            "PING-MAGNET",
            "PING-BLANK",
        ] {
            assert!(
                failed.contains(&bad.to_string()),
                "Ping target {bad} must be aborted via Fetch.failRequest; failed={failed:?}"
            );
            assert!(
                !continued.contains(&bad.to_string()),
                "Ping target {bad} must NOT be continued"
            );
        }
        assert!(continued.contains(&"PING-SAFE".to_string()));
        assert!(!failed.contains(&"PING-SAFE".to_string()));

        // Verify Ping did NOT mutate last_post_at, recent_requests, recent_req_headers, or claim download,
        // and magnet: Ping did NOT trigger UnwrappedUrl.
        {
            let inner = mgr.shared.inner.lock();
            assert!(
                inner.last_post_at.is_none(),
                "Ping POST must not poison last_post_at"
            );
            assert!(
                inner.recent_requests.is_empty(),
                "Ping must not mutate recent_requests"
            );
            assert!(
                inner.recent_req_headers.is_empty(),
                "Ping must not mutate recent_req_headers"
            );
            assert!(
                !inner.preintercept_claimed,
                "Ping must not trigger download pre-intercept"
            );
        }
        assert!(
            rx.try_recv().is_err(),
            "Ping requests (including magnet: ping) must not emit capture/unwrap events"
        );

        cdp.close().await;
    }

    #[test]
    fn should_treat_preintercept_as_slot_busy_requires_confirmed_response_stage() {
        let slot_verdict = PreInterceptVerdict::SlotContention {
            reason: "HTTP 503 Parallel downloads are not allowed".into(),
        };
        assert!(!should_treat_preintercept_as_slot_busy(
            &slot_verdict,
            false,
            false
        ));
        assert!(!should_treat_preintercept_as_slot_busy(
            &slot_verdict,
            false,
            true
        ));
        assert!(!should_treat_preintercept_as_slot_busy(
            &slot_verdict,
            true,
            false
        ));
        assert!(should_treat_preintercept_as_slot_busy(
            &slot_verdict,
            true,
            true
        ));

        let rejected_slot = PreInterceptVerdict::Rejected {
            reason: "HTTP 503 Parallel downloads are not allowed".into(),
        };
        assert!(!should_treat_preintercept_as_slot_busy(
            &rejected_slot,
            false,
            false
        ));
        assert!(!should_treat_preintercept_as_slot_busy(
            &rejected_slot,
            false,
            true
        ));
        assert!(!should_treat_preintercept_as_slot_busy(
            &rejected_slot,
            true,
            false
        ));
        assert!(should_treat_preintercept_as_slot_busy(
            &rejected_slot,
            true,
            true
        ));

        let rejected_non_slot = PreInterceptVerdict::Rejected {
            reason: "received text/html instead of binary".into(),
        };
        assert!(!should_treat_preintercept_as_slot_busy(
            &rejected_non_slot,
            true,
            true
        ));

        for is_resp in [false, true] {
            for confirmed in [false, true] {
                assert!(!should_treat_preintercept_as_slot_busy(
                    &PreInterceptVerdict::Claimed,
                    is_resp,
                    confirmed
                ));
            }
        }
    }

    #[tokio::test]
    async fn request_stage_slot_contention_bypasses_and_resumes_chrome_instead_of_aborting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let methods_srv = methods_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                methods_srv.lock().push(method.clone());
                let resp = match method.as_str() {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/req-slot-bypass");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 3;
            inner.preintercept_claimed = true;
            inner.context.orig_url = "https://cf-host.example/file/99".into();
            inner.context.auto_advance = false;
        }

        let ctx = mgr.shared.inner.lock().context.clone();
        let challenge_url = "https://dl1.cf-host.example/download/cf-503-challenge.zip".to_string();
        let mgr_task = mgr.clone();
        let url_clone = challenge_url.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .handle_preintercept_download(
                    url_clone,
                    HashMap::new(),
                    ctx,
                    "https://cf-host.example/file/99".into(),
                    DEFAULT_CAPTURE_USER_AGENT.into(),
                    3,
                    0,
                    "REQ-SLOT-3".into(),
                    false,
                    None,
                    None,
                )
                .await;
        });

        let mut saw_retry = false;
        let mut saw_completed = false;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .ok()
            .flatten()
        {
            match ev {
                CaptureEvent::PreInterceptDownload { verdict_tx, .. } => {
                    let _ = verdict_tx.send(PreInterceptVerdict::SlotContention {
                        reason: "HTTP 503 Service Unavailable (Cloudflare challenge)".into(),
                    });
                }
                CaptureEvent::PreInterceptRetry { .. } => saw_retry = true,
                CaptureEvent::Completed(_) => saw_completed = true,
                CaptureEvent::Activity(a) if a.state == "probing" => break,
                _ => {}
            }
        }
        handle.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(
            !saw_retry,
            "Request-stage SlotContention must NOT emit PreInterceptRetry"
        );
        assert!(
            !saw_completed,
            "Request-stage SlotContention must NOT emit Completed"
        );
        assert!(
            is_preintercept_bypassed(&challenge_url),
            "Request-stage SlotContention must mark exact-URL bypass"
        );
        assert!(
            !mgr.shared.inner.lock().preintercept_claimed,
            "Request-stage SlotContention must release preintercept_claimed"
        );
        let methods = methods_seen.lock().clone();
        assert!(
            methods.iter().any(|m| m == "Fetch.continueRequest"),
            "Request-stage SlotContention must resume Chromium via Fetch.continueRequest; saw {methods:?}"
        );
        assert!(
            !methods.iter().any(|m| m == "Fetch.failRequest"),
            "Request-stage SlotContention must NOT abort Chromium via Fetch.failRequest; saw {methods:?}"
        );
        cdp.close().await;
    }
}

#[cfg(test)]
mod phase2c_tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use tempfile::tempdir;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;
    use tokio_tungstenite::tungstenite::Message;

    #[test]
    fn session_context_and_request_debug_redact_proxy_credentials() {
        let ctx = SessionContext {
            orig_url: "https://host.example/file".into(),
            save_dir: PathBuf::from("/tmp/dl"),
            route_id: "proxy-1".into(),
            proxy_url: "socks5h://alice:SUPER_SECRET_PROXY_PW@proxy.example:1080".into(),
            auto_advance: true,
            premium_multi_chunk: false,
        };
        let ctx_dbg = format!("{ctx:?}");
        assert!(ctx_dbg.contains("<redacted>"));
        assert!(!ctx_dbg.contains("SUPER_SECRET_PROXY_PW"));
        assert!(!ctx_dbg.contains("alice"));

        let mut req = CaptureSessionRequest::new("https://host.example/file");
        req.route.proxy_url = Some("http://bob:ROUTE_SECRET_PW@10.0.0.2:8080".into());
        req.route.password = "DIRECT_ROUTE_PW".into();
        req.chromium_proxy_endpoint = Some((
            "http://carol:ENDPOINT_SECRET_PW@127.0.0.1:9999".into(),
            "carol".into(),
            "ENDPOINT_PASS_2".into(),
        ));
        let req_dbg = format!("{req:?}");
        assert!(req_dbg.contains("<redacted>"));
        assert!(!req_dbg.contains("ROUTE_SECRET_PW"));
        assert!(!req_dbg.contains("DIRECT_ROUTE_PW"));
        assert!(!req_dbg.contains("ENDPOINT_SECRET_PW"));
        assert!(!req_dbg.contains("ENDPOINT_PASS_2"));
        assert!(!req_dbg.contains("carol"));
    }

    #[tokio::test]
    async fn dropped_verdict_tx_resumes_chrome_instead_of_claiming() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let methods_srv = methods_seen.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                methods_srv.lock().push(method.clone());
                let resp = match method.as_str() {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/dropped-verdict");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 50;
            inner.cancel_gen = 1;
            inner.preintercept_claimed = true;
            inner.context.orig_url = "https://host.example/dl/50".into();
        }
        let ctx = mgr.shared.inner.lock().context.clone();
        let drop_url = "https://cdn.host.example/dropped-verdict-50.bin".to_string();
        let mgr_task = mgr.clone();
        let drop_url_task = drop_url.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .handle_preintercept_download(
                    drop_url_task,
                    HashMap::new(),
                    ctx,
                    "https://host.example/dl/50".into(),
                    DEFAULT_CAPTURE_USER_AGENT.into(),
                    50,
                    1,
                    "REQ-DROP-1".into(),
                    true,
                    Some(crate::policy::CdpResponseClassification {
                        is_download: true,
                        filename: "dropped-verdict-50.bin".into(),
                        content_length: 1024,
                        supports_range: true,
                    }),
                    None,
                )
                .await;
        });

        // Receive PreInterceptDownload and immediately DROP verdict_tx without sending!
        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            CaptureEvent::PreInterceptDownload { verdict_tx, .. } => drop(verdict_tx),
            other => panic!("expected PreInterceptDownload, got {other:?}"),
        }

        handle.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CaptureEvent::Completed(_)),
                "dropped verdict_tx MUST NEVER emit Completed"
            );
        }
        assert!(
            !mgr.shared.inner.lock().preintercept_claimed,
            "dropped verdict_tx must release preintercept_claimed"
        );
        assert!(
            is_preintercept_bypassed(&drop_url),
            "dropped verdict_tx must mark exact-URL bypass"
        );
        let methods = methods_seen.lock().clone();
        assert!(
            methods.iter().any(|m| m == "Fetch.continueResponse"),
            "dropped verdict_tx must resume Chromium via Fetch.continueResponse; saw {methods:?}"
        );
        assert!(
            !methods.iter().any(|m| m == "Fetch.failRequest"),
            "dropped verdict_tx MUST NEVER abort Chromium via Fetch.failRequest; saw {methods:?}"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn per_guid_cancel_download_cancels_only_target_and_preserves_sibling_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let canceled_guids = Arc::new(Mutex::new(Vec::<String>::new()));
        let cg_srv = canceled_guids.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Browser.cancelDownload"
                    && let Some(g) = req["params"]["guid"].as_str()
                {
                    cg_srv.lock().push(g.to_string());
                }
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/per-guid-cancel");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let dir = tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let part1 = staging.join("G-ONE");
        let part2 = staging.join("G-TWO");
        fs::write(&part1, b"part1").unwrap();
        fs::write(&part2, b"part2").unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 60;
            for (guid, path) in [("G-ONE", part1.clone()), ("G-TWO", part2.clone())] {
                inner.live_downloads.insert(
                    guid.into(),
                    LiveBrowserDownload {
                        guid: guid.into(),
                        orig_url: "https://example.com/page".into(),
                        url: format!("https://cdn.example.com/{guid}.bin"),
                        filename: format!("{guid}.bin"),
                        headers: HashMap::new(),
                        host_key: "example".into(),
                        route_id: "direct".into(),
                        part_path: path,
                        total_bytes: 5,
                        received_bytes: 2,
                        last_bytes: 2,
                        last_tick: Instant::now(),
                        ewma_bps: 10.0,
                        session_seq: 60,
                        cancelled: false,
                        completed: false,
                    },
                );
            }
        }

        // Unknown GUID returns false without touching anything
        assert!(!mgr.cancel_download("G-UNKNOWN").await);
        assert_eq!(mgr.shared.inner.lock().live_downloads.len(), 2);

        // Cancel ONLY G-ONE
        assert!(mgr.cancel_download("G-ONE").await);
        assert_eq!(canceled_guids.lock().as_slice(), &["G-ONE".to_string()]);
        assert!(!mgr.shared.inner.lock().live_downloads.contains_key("G-ONE"));
        assert!(mgr.shared.inner.lock().live_downloads.contains_key("G-TWO"));
        assert!(mgr.has_active_stream());
        assert!(
            !part1.exists(),
            "cancelled stream staging file should be unlinked"
        );
        assert!(
            part2.exists(),
            "sibling stream staging file must remain intact"
        );

        // Sibling stream G-TWO completes cleanly
        mgr.on_download_progress(&json!({
            "guid": "G-TWO",
            "state": "completed",
            "receivedBytes": 5,
            "totalBytes": 5,
            "filePath": part2.to_string_lossy()
        }))
        .await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mut saw_g2_finished = false;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::BrowserStreamFinished { guid, .. } = ev
                && guid == "G-TWO"
            {
                saw_g2_finished = true;
            }
        }
        assert!(
            saw_g2_finished,
            "sibling stream G-TWO must still complete after G-ONE was cancelled"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn download_will_begin_handoff_callback_cancels_chromium_or_keeps_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let canceled_guids = Arc::new(Mutex::new(Vec::<String>::new()));
        let cg_srv = canceled_guids.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                if method == "Browser.cancelDownload"
                    && let Some(g) = req["params"]["guid"].as_str()
                {
                    cg_srv.lock().push(g.to_string());
                }
                let resp = match method {
                    "Storage.getCookies" => json!({
                        "id": id,
                        "result": {
                            "cookies": [{
                                "name": "dl_tok",
                                "value": "cookie_abc",
                                "domain": ".filehost.example",
                                "path": "/",
                                "secure": true,
                                "httpOnly": true,
                                "expires": 0
                            }]
                        }
                    }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/handoff-cb");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        // Case 1: Callback returns true -> cancels Chromium download and hands off natively
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 70;
            inner.cancel_gen = 0;
            inner.targets.set_primary("MAIN-70", None);
            inner.context.orig_url = "https://filehost.example/dl/1".into();
        }
        let observed_info = Arc::new(Mutex::new(None::<PreInterceptInfo>));
        let obs_clone = observed_info.clone();
        mgr.set_download_handoff_callback(Some(Arc::new(move |info: PreInterceptInfo| {
            let obs = obs_clone.clone();
            Box::pin(async move {
                *obs.lock() = Some(info);
                true
            })
        })));

        mgr.on_download_will_begin(&json!({
            "guid": "G-HANDOFF-TRUE",
            "frameId": "MAIN-70",
            "url": "https://cdn.filehost.example/archive.7z",
            "suggestedFilename": "archive.7z"
        }))
        .await;

        assert!(
            canceled_guids
                .lock()
                .contains(&"G-HANDOFF-TRUE".to_string()),
            "handoff returning true MUST cancel Chromium's single-stream download"
        );
        assert!(
            !mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-HANDOFF-TRUE"),
            "handed-off download must not be tracked as a live browser stream"
        );
        let seen = observed_info
            .lock()
            .clone()
            .expect("callback must receive PreInterceptInfo");
        assert_eq!(seen.guid, "G-HANDOFF-TRUE");
        assert_eq!(seen.filename, "archive.7z");
        assert_eq!(seen.cookie_header, "dl_tok=cookie_abc");

        let mut saw_completed = false;
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CaptureEvent::BrowserStreamStarted { .. }),
                "handed-off download must NOT emit BrowserStreamStarted"
            );
            if let CaptureEvent::Completed(res) = ev {
                assert_eq!(res.final_url, "https://cdn.filehost.example/archive.7z");
                assert!(res.supports_range);
                assert!(res.downloaded_file.is_none());
                saw_completed = true;
            }
        }
        assert!(saw_completed, "handed-off download must emit Completed");

        // Case 2: Callback returns false -> keeps Chromium browser stream active
        let mgr2 = CaptureSessionManager::new();
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        {
            let mut inner = mgr2.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx2);
            inner.session_seq = 71;
            inner.cancel_gen = 0;
            inner.targets.set_primary("MAIN-71", None);
            inner.context.orig_url = "https://filehost.example/dl/2".into();
        }
        mgr2.set_download_handoff_callback(Some(Arc::new(|_info| Box::pin(async { false }))));

        mgr2.on_download_will_begin(&json!({
            "guid": "G-HANDOFF-FALSE",
            "frameId": "MAIN-71",
            "url": "https://cdn.filehost.example/fallback.zip",
            "suggestedFilename": "fallback.zip"
        }))
        .await;

        assert!(
            !canceled_guids
                .lock()
                .contains(&"G-HANDOFF-FALSE".to_string()),
            "handoff returning false must NOT cancel Chromium download"
        );
        assert!(
            mgr2.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-HANDOFF-FALSE")
        );
        let ev2 = rx2.try_recv().unwrap();
        assert!(matches!(
            ev2,
            CaptureEvent::BrowserStreamStarted { guid, .. } if guid == "G-HANDOFF-FALSE"
        ));
        cdp.close().await;
    }

    #[tokio::test]
    async fn suppress_duplicate_captcha_toast_across_headless_to_visible_promotion() {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let gate_url = "https://host.example/dl/gate-1";
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 2;
            inner.human_gate_notified_seq = 1;
            inner.context.orig_url = gate_url.into();
            inner.current_url = gate_url.into();
            inner.suppress_human_gate_toast_url = Some(gate_url.into());
        }

        // Same human-gate URL reloaded in promoted visible window -> CaptchaRequired MUST be suppressed!
        let probe_same = json!({
            "state": "human_gate",
            "url": gate_url,
            "reason": "turnstile"
        })
        .to_string();
        mgr.handle_flow_probe_result(&probe_same, 2, "SID-2", false)
            .await;

        let mut saw_captcha_same = false;
        let mut saw_activity_gate = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::CaptchaRequired { .. } => saw_captcha_same = true,
                CaptureEvent::Activity(act) if act.state == "human_gate" => {
                    saw_activity_gate = true;
                }
                _ => {}
            }
        }
        assert!(
            !saw_captcha_same,
            "reloading exact same human-gate URL after headless->visible promotion must suppress duplicate CaptchaRequired toast"
        );
        assert!(
            saw_activity_gate,
            "human_gate CaptureActivity banner must still update"
        );
        assert!(
            mgr.shared
                .inner
                .lock()
                .suppress_human_gate_toast_url
                .is_none(),
            "suppression token must be consumed once matched"
        );

        // Different human-gate URL -> CaptchaRequired MUST NOT be suppressed!
        let other_gate_url = "https://host.example/dl/gate-2";
        {
            let mut inner = mgr.shared.inner.lock();
            inner.session_seq = 3;
            inner.current_url = other_gate_url.into();
            inner.suppress_human_gate_toast_url = Some(gate_url.into());
        }
        let probe_other = json!({
            "state": "human_gate",
            "url": other_gate_url,
            "reason": "hcaptcha"
        })
        .to_string();
        mgr.handle_flow_probe_result(&probe_other, 3, "SID-3", false)
            .await;

        let mut saw_captcha_other = false;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::CaptchaRequired { url, .. } = ev
                && url == other_gate_url
            {
                saw_captcha_other = true;
            }
        }
        assert!(
            saw_captcha_other,
            "a different human-gate URL MUST still emit CaptchaRequired"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn startup_fast_fails_when_browser_process_exits_immediately() {
        let dir = tempdir().unwrap();
        let bin = if Path::new("/bin/false").exists() {
            "/bin/false"
        } else {
            "/usr/bin/false"
        };
        let mgr = CaptureSessionManager::new();
        let (tx, _rx) = mpsc::unbounded_channel();
        let req = CaptureSessionRequest::new("https://example.com/file.zip");
        let spec = CaptureBrowserSpec {
            id: "chrome".into(),
            name: "Crash Browser".into(),
            short_name: "Crash".into(),
            kind: CaptureBrowserKind::Native,
            available: true,
            path: bin.into(),
            command: vec![bin.into()],
            flatpak_id: String::new(),
            recommended: false,
            active: false,
            note: String::new(),
        };

        let started = Instant::now();
        let err = mgr
            .open_url_with_spec(
                req,
                tx,
                OpenUrlLaunchSpec {
                    my_cancel_gen: 0,
                    expected_session_seq: None,
                    initial_state: "probing",
                    browser_spec: spec,
                    capture_root_override: Some(dir.path().to_path_buf()),
                    navigate_url_override: None,
                    seed_cookies: Vec::new(),
                },
            )
            .await
            .unwrap_err();
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "crashed browser must fast-fail (<2s) instead of waiting 10s, took {elapsed:?}"
        );
        assert!(
            err.to_string().contains("exited prematurely"),
            "expected premature-exit diagnostic, got: {err}"
        );
        assert!(
            !mgr.current_activity().active,
            "activity must reset to idle after startup fast-fail"
        );
    }

    #[tokio::test]
    async fn cdp_event_pump_decouples_slow_download_will_begin_from_fetch_events_and_replays_early_progress()
     {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cookies_entered = Arc::new(Notify::new());
        let ce_srv = cookies_entered.clone();
        let release_cookies = Arc::new(Notify::new());
        let rc_srv = release_cookies.clone();
        let fetch_continued = Arc::new(Notify::new());
        let fc_srv = fetch_continued.clone();
        let (push_tx, mut push_rx) = mpsc::unbounded_channel::<Value>();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            let mut pending_cookie_id: Option<u64> = None;
            loop {
                tokio::select! {
                    Some(ev) = push_rx.recv() => {
                        ws.send(Message::Text(ev.to_string().into())).await.unwrap();
                    }
                    _ = rc_srv.notified(), if pending_cookie_id.is_some() => {
                        if let Some(id) = pending_cookie_id.take() {
                            let resp = json!({ "id": id, "result": { "cookies": [] } });
                            ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                        }
                    }
                    msg = ws.next() => {
                        let Some(Ok(Message::Text(txt))) = msg else { break };
                        let req: Value = serde_json::from_str(&txt).unwrap();
                        let id = req["id"].as_u64().unwrap();
                        let method = req["method"].as_str().unwrap();
                        if method == "Storage.getCookies" {
                            pending_cookie_id = Some(id);
                            ce_srv.notify_one();
                        } else {
                            if method == "Fetch.continueRequest"
                                && req["params"]["requestId"].as_str() == Some("REQ-FAST-1")
                            {
                                fc_srv.notify_one();
                            }
                            let resp = json!({ "id": id, "result": {} });
                            ws.send(Message::Text(resp.to_string().into())).await.unwrap();
                        }
                    }
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/pump-decouple");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 80;
            inner.targets.set_primary("MAIN-80", None);
            inner.context.orig_url = "https://1fichier.com/?fast".into();
        }
        mgr.spawn_cdp_event_pump(cdp.clone(), cdp.subscribe());

        // 1. Push Browser.downloadWillBegin (which will block on Storage.getCookies)
        push_tx
            .send(json!({
                "method": "Browser.downloadWillBegin",
                "params": {
                    "guid": "G-ASYNC",
                    "frameId": "MAIN-80",
                    "url": "https://a-12.1fichier.com/c80",
                    "suggestedFilename": "fast.bin"
                }
            }))
            .unwrap();
        // Wait until slow Storage.getCookies is actively blocked in flight
        tokio::time::timeout(Duration::from_secs(2), cookies_entered.notified())
            .await
            .expect("Storage.getCookies must start");

        // 2. While downloadWillBegin is still blocked, push an early Browser.downloadProgress AND
        // a Fetch.requestPaused event!
        push_tx
            .send(json!({
                "method": "Browser.downloadProgress",
                "params": {
                    "guid": "G-ASYNC",
                    "state": "inProgress",
                    "receivedBytes": 512,
                    "totalBytes": 1024
                }
            }))
            .unwrap();
        push_tx
            .send(json!({
                "method": "Fetch.requestPaused",
                "params": {
                    "requestId": "REQ-FAST-1",
                    "resourceType": "Other",
                    "request": { "url": "https://1fichier.com/style.css", "method": "GET", "headers": {} }
                }
            }))
            .unwrap();

        // Fetch.requestPaused MUST be processed immediately while Storage.getCookies is STILL blocked!
        tokio::time::timeout(Duration::from_secs(1), fetch_continued.notified())
            .await
            .expect("CDP event pump MUST NOT be blocked by slow Browser.downloadWillBegin RPCs");

        // 3. Now release Storage.getCookies -> both BrowserStreamStarted and buffered progress replay!
        release_cookies.notify_one();

        let mut saw_started = false;
        let mut saw_replayed_progress = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !(saw_started && saw_replayed_progress) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
            {
                match ev {
                    CaptureEvent::BrowserStreamStarted { guid, .. } if guid == "G-ASYNC" => {
                        saw_started = true;
                    }
                    CaptureEvent::BrowserStreamProgress {
                        guid,
                        received_bytes,
                        total_bytes,
                        ..
                    } if guid == "G-ASYNC" && received_bytes == 512 && total_bytes == 1024 => {
                        saw_replayed_progress = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(
            saw_started,
            "BrowserStreamStarted must fire once downloadWillBegin completes"
        );
        assert!(
            saw_replayed_progress,
            "early Browser.downloadProgress received during async downloadWillBegin must replay"
        );
        cdp.close().await;
    }

    #[test]
    fn flatpak_launch_args_use_die_with_parent_instead_of_global_kill() {
        let root = PathBuf::from("/tmp/aether-capture-test");
        let chrome_args = vec![
            "--remote-debugging-port=9222".into(),
            "--user-data-dir=/tmp/aether-capture-test/profile".into(),
        ];
        let args = super::launcher::build_flatpak_run_args(
            &root,
            "com.google.Chrome",
            chrome_args.clone(),
        );
        assert_eq!(args[0], "run");
        assert_eq!(args[1], "--die-with-parent");
        assert_eq!(args[2], "--filesystem=/tmp/aether-capture-test");
        assert_eq!(args[3], "com.google.Chrome");
        assert_eq!(&args[4..], chrome_args.as_slice());
    }

    #[tokio::test]
    async fn download_will_begin_empty_url_guard_has_active_stream_and_handoff_staging_cleanup() {
        let dir = tempdir().unwrap();
        let staging = dir.path().join("staging");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&staging).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.staging_dir = staging.clone();
            inner.session_seq = 91;
            inner.in_flight_download_begins.insert("G-EMPTY-URL".into());
        }
        // `has_active_stream()` MUST return true while `in_flight_download_begins` is non-empty!
        assert!(
            mgr.has_active_stream(),
            "in_flight_download_begins must count as an active stream so Chromium is never killed mid-probe"
        );

        // Empty-URL Browser.downloadWillBegin must clear `in_flight_download_begins` via ClearInFlightDownloadGuard
        mgr.on_download_will_begin(&json!({
            "guid": "G-EMPTY-URL",
            "url": "",
            "frameId": "MAIN"
        }))
        .await;
        assert!(
            !mgr.shared
                .inner
                .lock()
                .in_flight_download_begins
                .contains("G-EMPTY-URL"),
            "empty-URL downloadWillBegin must not leak guid in in_flight_download_begins"
        );
        assert!(!mgr.has_active_stream());

        // When `handed_off == true`, validated `filePath` entries from `pending_download_progress`
        // must be unlinked while paths outside `staging_dir` remain untouched, and `PreInterceptInfo`
        // must carry `session_seq`.
        let staged_early = staging.join("early_buffered.bin");
        let staged_early_cr = staging.join("early_buffered.bin.crdownload");
        let outside_file = outside.join("keep_me.bin");
        fs::write(&staged_early, b"partial").unwrap();
        fs::write(&staged_early_cr, b"cr").unwrap();
        fs::write(&outside_file, b"keep").unwrap();

        let (tx, _rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 92;
            inner.targets.set_primary("MAIN-92", None);
            inner.context.orig_url = "https://filehost.example/dl/92".into();
            inner
                .in_flight_download_begins
                .insert("G-HANDOFF-CLEAN".into());
            inner.pending_download_progress.insert(
                "G-HANDOFF-CLEAN".into(),
                vec![
                    json!({
                        "guid": "G-HANDOFF-CLEAN",
                        "state": "inProgress",
                        "receivedBytes": 16,
                        "totalBytes": 100,
                        "filePath": staged_early.to_string_lossy()
                    }),
                    json!({
                        "guid": "G-HANDOFF-CLEAN",
                        "state": "inProgress",
                        "receivedBytes": 32,
                        "totalBytes": 100,
                        "filePath": outside_file.to_string_lossy()
                    }),
                ],
            );
        }
        let seen_seq = Arc::new(Mutex::new(None::<u64>));
        let seen_seq_cb = seen_seq.clone();
        mgr.set_download_handoff_callback(Some(Arc::new(move |info: PreInterceptInfo| {
            let ss = seen_seq_cb.clone();
            Box::pin(async move {
                *ss.lock() = Some(info.session_seq);
                true
            })
        })));

        mgr.on_download_will_begin(&json!({
            "guid": "G-HANDOFF-CLEAN",
            "frameId": "MAIN-92",
            "url": "https://cdn.filehost.example/92.zip",
            "suggestedFilename": "92.zip"
        }))
        .await;

        assert_eq!(
            *seen_seq.lock(),
            Some(92),
            "PreInterceptInfo must carry session_seq"
        );
        assert!(
            !staged_early.exists() && !staged_early_cr.exists(),
            "validated buffered filePath inside staging_dir must be unlinked on handoff"
        );
        assert!(
            outside_file.exists(),
            "unvalidated filePath outside staging_dir must NEVER be unlinked"
        );
    }

    #[tokio::test]
    async fn cancel_download_does_not_leak_cancelled_guids_and_resets_streaming_to_idle() {
        let dir = tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let part_last = staging.join("G-LAST");
        fs::write(&part_last, b"data").unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 95;
            inner.in_human_gate = false;
            inner.last_activity = CaptureActivity {
                active: true,
                state: "streaming".into(),
                host: "example.com".into(),
                label: "Capturing download".into(),
                countdown_seconds: 0,
                countdown_total: 0,
                browser_visible: false,
            };
            inner.live_downloads.insert(
                "G-LAST".into(),
                LiveBrowserDownload {
                    guid: "G-LAST".into(),
                    orig_url: "https://example.com/page".into(),
                    url: "https://cdn.example.com/last.bin".into(),
                    filename: "last.bin".into(),
                    headers: HashMap::new(),
                    host_key: "example".into(),
                    route_id: "direct".into(),
                    part_path: part_last.clone(),
                    total_bytes: 100,
                    received_bytes: 50,
                    last_bytes: 50,
                    last_tick: Instant::now(),
                    ewma_bps: 10.0,
                    session_seq: 95,
                    cancelled: false,
                    completed: false,
                },
            );
        }

        assert!(mgr.cancel_download("G-LAST").await);
        {
            let inner = mgr.shared.inner.lock();
            assert!(
                !inner.cancelled_download_guids.contains("G-LAST"),
                "cancelling an already-live download must not leak into cancelled_download_guids"
            );
            assert_eq!(inner.last_activity.state, "idle");
            assert!(!inner.last_activity.active);
        }
        let mut saw_idle = false;
        while let Ok(ev) = rx.try_recv() {
            if let CaptureEvent::Activity(act) = ev
                && !act.active
                && act.state == "idle"
            {
                saw_idle = true;
            }
        }
        assert!(
            saw_idle,
            "cancelling the last streaming download must emit idle CaptureActivity"
        );

        // Conversely, cancelling an IN-FLIGHT download MUST record in cancelled_download_guids
        {
            let mut inner = mgr.shared.inner.lock();
            inner.in_flight_download_begins.insert("G-INFLIGHT".into());
        }
        assert!(mgr.cancel_download("G-INFLIGHT").await);
        assert!(
            mgr.shared
                .inner
                .lock()
                .cancelled_download_guids
                .contains("G-INFLIGHT"),
            "cancelling an in-flight downloadWillBegin must record in cancelled_download_guids"
        );
    }

    #[tokio::test]
    async fn suppress_human_gate_toast_url_canonicalizes_trailing_slash() {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 12;
            inner.human_gate_notified_seq = 11;
            inner.context.orig_url = "https://host.example".into();
            inner.current_url = "https://host.example/".into();
            inner.suppress_human_gate_toast_url = Some("https://host.example".into());
        }

        let probe = json!({
            "state": "human_gate",
            "url": "https://host.example/",
            "reason": "turnstile"
        })
        .to_string();
        mgr.handle_flow_probe_result(&probe, 12, "SID-12", false)
            .await;

        let mut saw_captcha = false;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, CaptureEvent::CaptchaRequired { .. }) {
                saw_captcha = true;
            }
        }
        assert!(
            !saw_captcha,
            "\"https://host.example\" must match canonicalized \"https://host.example/\" and suppress duplicate toast"
        );
    }

    #[tokio::test]
    async fn subresource_ssrf_blocks_internal_fetch_xhr_image_script_ws_and_allows_public_and_loopback_session()
     {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let actions = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let actions_srv = actions.clone();
        let continued_notify = Arc::new(Notify::new());
        let cont_srv = continued_notify.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                let req_id = req
                    .pointer("/params/requestId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let is_cont = method == "Fetch.continueRequest";
                actions_srv.lock().push((method, req_id));
                if is_cont {
                    cont_srv.notify_waiters();
                }
                let resp = json!({ "id": id, "result": {} });
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/ssrf-subres");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.session_seq = 50;
            inner.context.orig_url = "https://filehost.example/dl/1".into();
        }

        // All subresource types targeting internal/metadata/file URLs MUST be failed on remote sessions
        for (idx, (rtype, url)) in [
            ("Fetch", "http://127.0.0.1:9222/json/list"),
            ("XHR", "http://169.254.169.254/latest/meta-data/"),
            ("Image", "http://10.0.0.1/secret.png"),
            ("Script", "http://192.168.1.1/router.js"),
            ("WebSocket", "ws://[::1]:8080/ws"),
            ("Fetch", "file:///etc/passwd"),
        ]
        .iter()
        .enumerate()
        {
            let rid = format!("SSRF-{idx}");
            mgr.on_fetch_request_paused(
                &json!({
                    "requestId": rid,
                    "resourceType": rtype,
                    "request": { "url": url, "method": "GET", "headers": {} }
                }),
                None,
            )
            .await;
        }
        // Public 172.67.* IP matched by broad `*://172.*/*` pattern MUST be continued cleanly
        let wait_pub = continued_notify.notified();
        tokio::pin!(wait_pub);
        wait_pub.as_mut().enable();
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "PUB-172",
                "resourceType": "Fetch",
                "request": { "url": "https://172.67.150.10/api", "method": "GET", "headers": {} }
            }),
            None,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(1), wait_pub)
            .await
            .expect("PUB-172 Fetch.continueRequest must arrive at CDP server");

        {
            let acts = actions.lock();
            for idx in 0..6 {
                let rid = format!("SSRF-{idx}");
                assert!(
                    acts.contains(&("Fetch.failRequest".into(), rid.clone())),
                    "internal subresource {rid} must be blocked with Fetch.failRequest: {acts:?}"
                );
            }
            assert!(
                acts.contains(&("Fetch.continueRequest".into(), "PUB-172".into())),
                "public 172.67.* subresource must be continued: {acts:?}"
            );
        }

        // On an explicitly loopback target session, loopback subresources MUST be allowed!
        actions.lock().clear();
        mgr.shared.inner.lock().context.orig_url = "http://127.0.0.1:8080/index.html".into();
        let wait_local = continued_notify.notified();
        tokio::pin!(wait_local);
        wait_local.as_mut().enable();
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "LOCAL-OK",
                "resourceType": "XHR",
                "request": { "url": "http://127.0.0.1:8080/api/status", "method": "GET", "headers": {} }
            }),
            None,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(1), wait_local)
            .await
            .expect("LOCAL-OK Fetch.continueRequest must arrive at CDP server");
        assert!(
            actions
                .lock()
                .contains(&("Fetch.continueRequest".into(), "LOCAL-OK".into())),
            "loopback subresource on loopback target session must be allowed"
        );

        cdp.close().await;
    }

    #[test]
    fn recent_req_headers_fifo_eviction_preserves_recent_headers_past_64_and_256_entries() {
        let mut map = BoundedFifoMap::<HashMap<String, String>>::new(128);
        for i in 0..160usize {
            let mut hdrs = HashMap::new();
            hdrs.insert("Referer".into(), format!("https://host.example/step/{i}"));
            map.insert(format!("https://cdn.example/asset-{i}"), hdrs);
        }
        assert_eq!(map.len(), 128);
        // Oldest 32 entries evicted (0..32), newest 128 entries (32..160) preserved!
        assert!(map.get("https://cdn.example/asset-0").is_none());
        assert!(map.get("https://cdn.example/asset-31").is_none());
        assert_eq!(
            map.get("https://cdn.example/asset-32")
                .and_then(|h| h.get("Referer"))
                .map(String::as_str),
            Some("https://host.example/step/32")
        );
        assert_eq!(
            map.get("https://cdn.example/asset-159")
                .and_then(|h| h.get("Referer"))
                .map(String::as_str),
            Some("https://host.example/step/159")
        );

        // Re-inserting an existing key updates its value without growing length or duplicating FIFO entries
        let mut updated = HashMap::new();
        updated.insert("Referer".into(), "https://host.example/updated".into());
        map.insert("https://cdn.example/asset-100".into(), updated);
        assert_eq!(map.len(), 128);
        assert_eq!(
            map.get("https://cdn.example/asset-100")
                .and_then(|h| h.get("Referer"))
                .map(String::as_str),
            Some("https://host.example/updated")
        );
    }

    #[tokio::test]
    async fn multi_human_gate_resets_after_two_non_gate_ticks_or_url_change() {
        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.event_tx = Some(tx);
            inner.session_seq = 40;
            inner.context.orig_url = "https://host.example/step1".into();
            inner.current_url = "https://host.example/step1".into();
        }

        let gate1 = json!({
            "state": "human_gate",
            "url": "https://host.example/step1",
            "reason": "turnstile_1"
        })
        .to_string();
        let countdown = json!({
            "state": "countdown",
            "url": "https://host.example/step1",
            "seconds": 5
        })
        .to_string();
        let gate2 = json!({
            "state": "human_gate",
            "url": "https://host.example/step2",
            "reason": "turnstile_2"
        })
        .to_string();

        // 1. First HumanGate emits CaptchaRequired
        mgr.handle_flow_probe_result(&gate1, 40, "S40", false).await;
        let mut captchas = 0usize;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, CaptureEvent::CaptchaRequired { .. }) {
                captchas += 1;
            }
        }
        assert_eq!(captchas, 1, "first HumanGate must emit CaptchaRequired");

        // 2. Duplicate tick on same HumanGate does NOT re-emit
        mgr.handle_flow_probe_result(&gate1, 40, "S40", false).await;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, CaptureEvent::CaptchaRequired { .. }) {
                captchas += 1;
            }
        }
        assert_eq!(
            captchas, 1,
            "consecutive HumanGate ticks must stay deduplicated"
        );

        // 3. Single transient non-gate tick on same URL does NOT prematurely reset
        mgr.handle_flow_probe_result(&countdown, 40, "S40", false)
            .await;
        assert_eq!(mgr.shared.inner.lock().human_gate_notified_seq, 40);

        // 4. Second consecutive non-gate tick cleanly resets human_gate_notified_seq to 0
        mgr.handle_flow_probe_result(&countdown, 40, "S40", false)
            .await;
        assert_eq!(mgr.shared.inner.lock().human_gate_notified_seq, 0);

        // 5. Second distinct CAPTCHA re-emits CaptchaRequired!
        mgr.shared.inner.lock().current_url = "https://host.example/step2".into();
        mgr.handle_flow_probe_result(&gate2, 40, "S40", false).await;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, CaptureEvent::CaptchaRequired { .. }) {
                captchas += 1;
            }
        }
        assert_eq!(
            captchas, 2,
            "second distinct HumanGate after clean exit must re-emit CaptchaRequired"
        );

        // 6. URL change during non-gate tick resets immediately in 1 tick
        mgr.shared.inner.lock().current_url = "https://host.example/step3".into();
        let countdown_step3 = json!({
            "state": "countdown",
            "url": "https://host.example/step3",
            "seconds": 3
        })
        .to_string();
        mgr.handle_flow_probe_result(&countdown_step3, 40, "S40", false)
            .await;
        assert_eq!(
            mgr.shared.inner.lock().human_gate_notified_seq,
            0,
            "URL change after HumanGate must reset human_gate_notified_seq immediately"
        );
    }

    #[tokio::test]
    async fn handoff_cancelled_download_does_not_emit_browser_stream_started() {
        let dir = tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = accept_async(tcp).await else {
                return;
            };
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let resp = json!({ "id": id, "result": {} });
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/handoff-cancel");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.staging_dir = staging.clone();
            inner.session_seq = 77;
            inner.targets.set_primary("MAIN-77", None);
            inner.context.orig_url = "https://host.example/file/77".into();
        }

        // Handoff callback simulates cancelling the browser download during probe, then declining handoff (`false`)
        let mgr_cb = mgr.clone();
        mgr.set_download_handoff_callback(Some(Arc::new(move |info: PreInterceptInfo| {
            let m = mgr_cb.clone();
            Box::pin(async move {
                m.cancel_browser_download_for_handoff(&info.guid, info.session_seq)
                    .await;
                false
            })
        })));

        mgr.on_download_will_begin(&json!({
            "guid": "G-CANCEL-HANDOFF",
            "frameId": "MAIN-77",
            "url": "https://cdn.host.example/77.zip",
            "suggestedFilename": "77.zip"
        }))
        .await;

        let mut saw_started = false;
        let mut saw_failed = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::BrowserStreamStarted { .. } => saw_started = true,
                CaptureEvent::BrowserStreamFailed { guid, .. } if guid == "G-CANCEL-HANDOFF" => {
                    saw_failed = true;
                }
                _ => {}
            }
        }
        assert!(
            !saw_started,
            "handoff-cancelled download must NEVER emit BrowserStreamStarted"
        );
        assert!(
            saw_failed,
            "handoff-cancelled download must emit BrowserStreamFailed"
        );
        assert!(
            !mgr.shared
                .inner
                .lock()
                .live_downloads
                .contains_key("G-CANCEL-HANDOFF"),
            "handoff-cancelled download must not be inserted into live_downloads"
        );

        cdp.close().await;
    }

    #[tokio::test]
    async fn third_party_binary_popup_routes_to_grace_reaps_html_and_never_elevates_to_allowed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let closed_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let ct_srv = closed_targets.clone();
        let cancelled_downloads = Arc::new(Mutex::new(Vec::<String>::new()));
        let cd_srv = cancelled_downloads.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("");
                match method {
                    "Target.closeTarget" => {
                        if let Some(tid) = req["params"]["targetId"].as_str() {
                            ct_srv.lock().push(tid.to_string());
                        }
                    }
                    "Browser.cancelDownload" => {
                        if let Some(g) = req["params"]["guid"].as_str() {
                            cd_srv.lock().push(g.to_string());
                        }
                    }
                    "Target.attachToTarget" => {
                        let resp = json!({ "id": id, "result": { "sessionId": "SID-ATTACHED" } });
                        let _ = ws.send(Message::Text(resp.to_string().into())).await;
                        continue;
                    }
                    _ => {}
                }
                let resp = json!({ "id": id, "result": {} });
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/popup-hijack");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.session_seq = 1;
            inner.targets.set_primary("MAIN-1", None);
            inner.context.orig_url = "https://1fichier.com/?abc123".into();
        }

        // 1. Third-party .zip popup first attaches as about:blank (stays in grace, never allowed),
        //    then navigates to untrusted .zip
        mgr.on_target_attached(&json!({
            "sessionId": "SID-EVIL",
            "targetInfo": { "type": "page", "targetId": "TAB-EVIL", "url": "about:blank" }
        }))
        .await;
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.targets.is_allowed_page("TAB-EVIL"));
            assert!(inner.targets.allowed_step_session("TAB-EVIL").is_none());
            assert!(inner.targets.is_grace_popup("TAB-EVIL"));
            assert!(inner.is_subframe("TAB-EVIL"));
        }

        mgr.on_target_changed(&json!({
            "targetInfo": { "type": "page", "targetId": "TAB-EVIL", "url": "https://untrusted-popup.example/bait.zip" }
        }))
        .await;
        {
            let inner = mgr.shared.inner.lock();
            assert!(
                !inner.targets.is_allowed_page("TAB-EVIL"),
                "third-party .zip popup MUST NOT remain in allowed_page_targets"
            );
            assert!(
                inner.targets.allowed_step_session("TAB-EVIL").is_none(),
                "third-party .zip popup MUST NOT remain in allowed_target_sessions"
            );
            assert!(
                inner.targets.is_grace_popup("TAB-EVIL"),
                "third-party .zip popup must route through grace_popup_targets"
            );
            assert!(
                inner.is_subframe("TAB-EVIL"),
                "third-party .zip popup must be gated as subframe"
            );
        }

        // 2. Third-party .exe popup attaching directly with URL must never enter allowed_page_targets
        mgr.on_target_attached(&json!({
            "sessionId": "SID-EXE",
            "targetInfo": { "type": "page", "targetId": "TAB-EXE", "url": "https://evil-dropper.example/setup.exe" }
        }))
        .await;
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.targets.is_allowed_page("TAB-EXE"));
            assert!(inner.targets.allowed_step_session("TAB-EXE").is_none());
        }
        // Attempting Browser.downloadWillBegin from untrusted third-party popup is blocked by is_subframe
        mgr.on_download_will_begin(&json!({
            "guid": "G-EVIL-EXE",
            "frameId": "TAB-EVIL",
            "url": "https://untrusted-popup.example/bait.exe",
            "suggestedFilename": "bait.exe"
        }))
        .await;
        assert!(
            cancelled_downloads
                .lock()
                .contains(&"G-EVIL-EXE".to_string()),
            "untrusted third-party popup download must be cancelled by subframe guard"
        );

        // 3. When TAB-EVIL serves HTML despite .zip URL, HTML-reaping guard immediately kills it
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "REQ-HTML-BAIT",
                "frameId": "TAB-EVIL",
                "resourceType": "Document",
                "responseStatusCode": 200,
                "responseHeaders": [
                    { "name": "Content-Type", "value": "text/html; charset=utf-8" }
                ],
                "request": {
                    "url": "https://untrusted-popup.example/bait.zip",
                    "method": "GET",
                    "headers": {}
                }
            }),
            None,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            closed_targets.lock().contains(&"TAB-EVIL".to_string()),
            "HTML response on third-party grace popup MUST immediately close target"
        );
        assert!(!mgr.shared.inner.lock().targets.is_grace_popup("TAB-EVIL"));

        // 4. Same-family Step-2 navigation IS allowed into allowed_page_targets
        mgr.on_target_changed(&json!({
            "targetInfo": { "type": "page", "targetId": "TAB-STEP2", "url": "https://dl.1fichier.com/step2" }
        }))
        .await;
        assert!(
            mgr.shared.inner.lock().targets.is_allowed_page("TAB-STEP2"),
            "same-family navigation must enter allowed_page_targets"
        );

        cdp.close().await;
    }

    #[tokio::test]
    async fn active_proxy_sig_distinguishes_remote_vs_loopback_on_same_proxy_url() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/proxy-loopback-sig");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.pid = Some(999_998);
            inner.cdp = Some(cdp.clone());
            // Active remote session using proxy http://127.0.0.1:8888 (target_is_loopback = false)
            inner.active_proxy_sig = (
                "http://127.0.0.1:8888".into(),
                String::new(),
                String::new(),
                false,
            );
            inner.headless_mode = false;
            inner.in_flight_download_begins.insert("G-STREAM".into());
        }

        // Loopback session using the exact same proxy URL MUST detect proxy_diff and return ProxyRouteBusy
        let mut req = CaptureSessionRequest::new("http://127.0.0.1:8080/local.bin");
        req.hidden_first = false;
        req.chromium_proxy_endpoint =
            Some(("http://127.0.0.1:8888".into(), String::new(), String::new()));

        let (tx, _rx) = mpsc::unbounded_channel();
        let fake_spec = CaptureBrowserSpec {
            id: "chrome".into(),
            name: "Chrome".into(),
            short_name: "Chrome".into(),
            kind: CaptureBrowserKind::Native,
            available: true,
            path: "/bin/true".into(),
            command: vec!["/bin/true".into()],
            flatpak_id: String::new(),
            recommended: false,
            active: true,
            note: String::new(),
        };
        let err = mgr
            .open_url_with_spec(
                req,
                tx,
                OpenUrlLaunchSpec {
                    my_cancel_gen: 0,
                    expected_session_seq: None,
                    initial_state: "probing",
                    browser_spec: fake_spec,
                    capture_root_override: None,
                    navigate_url_override: None,
                    seed_cookies: Vec::new(),
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, CaptureError::ProxyRouteBusy(_)),
            "loopback vs remote on same proxy must NOT share Chromium process; got {err:?}"
        );

        mgr.shared.inner.lock().pid = None;
        mgr.shared.inner.lock().in_flight_download_begins.clear();
        mgr.terminate_proc(None).await;
        cdp.close().await;
    }

    #[test]
    fn sub_target_eval_transient_errors_tolerate_retries_and_evict_configured_targets_on_threshold_or_terminal()
     {
        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.targets.promote_allowed_step("SUB-1", Some("SID-1"));
        }

        let transient_iw = CaptureError::IsolatedWorldUnavailable(
            "Page.createIsolatedWorld failed: frame navigating".into(),
        );
        let transient_to = CaptureError::CdpTimeout("Runtime.evaluate".into());

        // 1st and 2nd transient errors MUST NOT evict SUB-1
        assert!(!mgr.record_sub_target_eval_error("SUB-1", "SID-1", &transient_iw));
        assert!(!mgr.record_sub_target_eval_error("SUB-1", "SID-1", &transient_to));
        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(inner.targets.allowed_step_session("SUB-1"), Some("SID-1"));
            assert!(inner.targets.is_configured("SUB-1"));
        }

        // Stale session ID MUST be ignored without incrementing failure count or evicting SUB-1
        assert!(!mgr.record_sub_target_eval_error("SUB-1", "SID-STALE", &transient_iw));
        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(inner.targets.allowed_step_session("SUB-1"), Some("SID-1"));
            assert_eq!(inner.targets.eval_failures("SUB-1"), 2);
        }

        // Success resets failure counter so 2 more transient errors still do not evict
        mgr.clear_sub_target_eval_failures("SUB-1", "SID-1");
        assert!(!mgr.record_sub_target_eval_error("SUB-1", "SID-1", &transient_iw));
        assert!(!mgr.record_sub_target_eval_error("SUB-1", "SID-1", &transient_to));
        assert_eq!(
            mgr.shared
                .inner
                .lock()
                .targets
                .allowed_step_session("SUB-1"),
            Some("SID-1")
        );

        // 3rd consecutive transient error evicts BOTH allowed_target_sessions and configured_targets
        assert!(mgr.record_sub_target_eval_error("SUB-1", "SID-1", &transient_iw));
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.targets.allowed_step_session("SUB-1").is_none());
            assert!(
                !inner.targets.is_configured("SUB-1"),
                "evicted sub-target must also be removed from configured_targets so it can re-bind"
            );
            assert_eq!(inner.targets.eval_failures("SUB-1"), 0);
        }

        // Terminal error with stale session ID MUST NOT evict active SUB-2
        {
            let mut inner = mgr.shared.inner.lock();
            inner.targets.promote_allowed_step("SUB-2", Some("SID-2"));
        }
        let terminal = CaptureError::IsolatedWorldUnavailable(
            "Page.getFrameTree failed: CDP protocol error: {\"code\":-32001,\"message\":\"Session with given id not found\"}"
                .into(),
        );
        assert!(!mgr.record_sub_target_eval_error("SUB-2", "SID-OLD", &terminal));
        assert_eq!(
            mgr.shared
                .inner
                .lock()
                .targets
                .allowed_step_session("SUB-2"),
            Some("SID-2")
        );

        // Terminal error with matching session ID evicts immediately on first occurrence
        assert!(mgr.record_sub_target_eval_error("SUB-2", "SID-2", &terminal));
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.targets.allowed_step_session("SUB-2").is_none());
            assert!(!inner.targets.is_configured("SUB-2"));
        }
    }

    #[tokio::test]
    async fn blank_popup_target_never_bypasses_subframe_gating_or_repromotes_on_delayed_attach() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let failed_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let fr_srv = failed_reqs.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("");
                if method == "Fetch.failRequest"
                    && let Some(rid) = req["params"]["requestId"].as_str()
                {
                    fr_srv.lock().push(rid.to_string());
                }
                let resp = if method == "Target.attachToTarget" {
                    json!({ "id": id, "result": { "sessionId": "SID-PROMOTED" } })
                } else {
                    json!({ "id": id, "result": {} })
                };
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/blank-ordering");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.targets.set_primary("MAIN-1", None);
            inner.context.orig_url = "https://1fichier.com/?abc123".into();
            inner.current_url = "https://1fichier.com/?abc123".into();
        }

        // Simulate real Chromium ordering:
        // 1. Target.attachedToTarget(url="about:blank") arrives BEFORE targetInfoChanged
        mgr.on_target_attached(&json!({
            "sessionId": "SID-POP",
            "targetInfo": { "type": "page", "targetId": "TAB-POP", "url": "about:blank" }
        }))
        .await;
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.targets.is_allowed_page("TAB-POP"));
            assert!(inner.targets.allowed_step_session("TAB-POP").is_none());
            assert!(inner.targets.is_grace_popup("TAB-POP"));
            assert!(inner.is_subframe("TAB-POP"));
        }

        // 2. Fetch.requestPaused (Request stage) for https://evil.example/dl/bait.zip
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "REQ-EVIL-1",
                "frameId": "TAB-POP",
                "resourceType": "Document",
                "request": {
                    "url": "https://evil.example/dl/bait.zip",
                    "method": "GET",
                    "headers": {}
                }
            }),
            None,
        )
        .await;
        assert!(
            !mgr.shared.inner.lock().preintercept_claimed,
            "blank third-party popup MUST NOT claim pre-intercept at Request stage"
        );
        assert!(rx.try_recv().is_err());

        // 3. Fetch.requestPaused (Response stage) for https://evil.example/dl/bait.zip
        //    MUST abort immediately with Fetch.failRequest even though TAB-POP is in grace_popup_targets!
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "REQ-EVIL-RESP",
                "frameId": "TAB-POP",
                "resourceType": "Document",
                "responseStatusCode": 200,
                "responseHeaders": [
                    { "name": "Content-Type", "value": "application/zip" },
                    { "name": "Content-Disposition", "value": "attachment; filename=\"bait.zip\"" }
                ],
                "request": {
                    "url": "https://evil.example/dl/bait.zip",
                    "method": "GET",
                    "headers": {}
                }
            }),
            None,
        )
        .await;
        assert!(!mgr.shared.inner.lock().preintercept_claimed);
        assert!(
            failed_reqs.lock().contains(&"REQ-EVIL-RESP".to_string()),
            "untrusted download response on grace popup MUST be aborted via Fetch.failRequest immediately"
        );
        assert!(rx.try_recv().is_err());

        // 4. Target.targetInfoChanged demotes/keeps TAB-POP in grace; a delayed Target.attachedToTarget
        //    carrying "about:blank" MUST NEVER re-promote TAB-POP into allowed_page_targets!
        mgr.on_target_changed(&json!({
            "targetInfo": { "type": "page", "targetId": "TAB-POP", "url": "https://evil.example/dl/bait.zip" }
        }))
        .await;
        mgr.on_target_attached(&json!({
            "sessionId": "SID-POP-DELAYED",
            "targetInfo": { "type": "page", "targetId": "TAB-POP", "url": "about:blank" }
        }))
        .await;
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.targets.is_allowed_page("TAB-POP"));
            assert!(inner.targets.allowed_step_session("TAB-POP").is_none());
            assert!(inner.targets.is_grace_popup("TAB-POP"));
        }

        // 5. Target.targetCreated with url="about:blank" ALSO routes to grace until explicit allowed URL
        mgr.on_target_changed(&json!({
            "targetInfo": { "type": "page", "targetId": "TAB-LEGIT", "url": "about:blank" }
        }))
        .await;
        assert!(!mgr.shared.inner.lock().targets.is_allowed_page("TAB-LEGIT"));
        assert!(mgr.shared.inner.lock().targets.is_grace_popup("TAB-LEGIT"));

        mgr.on_target_changed(&json!({
            "targetInfo": { "type": "page", "targetId": "TAB-LEGIT", "url": "https://dl.1fichier.com/step2" }
        }))
        .await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.targets.is_allowed_page("TAB-LEGIT"));
            assert!(!inner.targets.is_grace_popup("TAB-LEGIT"));
            assert_eq!(
                inner.targets.allowed_step_session("TAB-LEGIT"),
                Some("SID-PROMOTED")
            );
        }

        cdp.close().await;
    }

    #[tokio::test]
    async fn flow_assistant_rejects_evicted_or_untrusted_sub_target_promotion_and_click() {
        // 1. Direct unit checks on try_promote_sub_target_probe
        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.session_seq = 5;
            inner.targets.set_primary("MAIN-1", Some("SID-MAIN"));
            inner.context.orig_url = "https://1fichier.com/?abc".into();
            inner.current_url = "https://1fichier.com/?abc".into();
            inner.targets.promote_allowed_step("SUB-1", Some("SID-SUB"));
        }

        // Empty, about:blank, third-party, ad, and SSRF URLs MUST be rejected
        for bad_url in [
            "",
            "about:blank",
            "https://evil.example/step2",
            "https://cdn.popads.net/click",
            "http://127.0.0.1:8080/admin",
        ] {
            assert!(
                !mgr.try_promote_sub_target_probe(5, "SUB-1", "SID-SUB", bad_url),
                "must reject untrusted sub_url {bad_url:?}"
            );
            assert_eq!(mgr.shared.inner.lock().targets.primary_id(), "MAIN-1");
        }

        // Wrong seq, mismatched sid, or evicted target MUST be rejected even with allowed URL
        assert!(!mgr.try_promote_sub_target_probe(
            4,
            "SUB-1",
            "SID-SUB",
            "https://dl.1fichier.com/step2"
        ));
        assert!(!mgr.try_promote_sub_target_probe(
            5,
            "SUB-1",
            "SID-WRONG",
            "https://dl.1fichier.com/step2"
        ));
        mgr.shared.inner.lock().targets.remove_non_primary("SUB-1");
        assert!(!mgr.try_promote_sub_target_probe(
            5,
            "SUB-1",
            "SID-SUB",
            "https://dl.1fichier.com/step2"
        ));
        assert_eq!(mgr.shared.inner.lock().targets.primary_id(), "MAIN-1");

        // 2. End-to-end flow_assistant_loop tick: evicted mid-eval OR untrusted-URL sub_tid
        //    MUST NEVER promote to primary_target_id or dispatch Input.dispatchMouseEvent!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mouse_events = Arc::new(Mutex::new(Vec::<String>::new()));
        let me_srv = mouse_events.clone();
        let sub_eval_done = Arc::new(Notify::new());
        let sub_done_srv = sub_eval_done.clone();

        let mgr_evict = mgr.clone();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("");
                let sid = req.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                let resp = match method {
                    "Page.getFrameTree" => json!({
                        "id": id,
                        "result": { "frameTree": { "frame": { "id": format!("F-{sid}") } } }
                    }),
                    "Page.createIsolatedWorld" => json!({
                        "id": id,
                        "result": { "executionContextId": 42 }
                    }),
                    "Runtime.evaluate" => {
                        if sid == "SID-MAIN" {
                            json!({
                                "id": id,
                                "result": {
                                    "result": {
                                        "type": "string",
                                        "value": json!({
                                            "state": "idle",
                                            "url": "https://1fichier.com/?abc"
                                        }).to_string()
                                    }
                                }
                            })
                        } else if sid == "SID-EVICTED" {
                            // Simulate TOCTOU eviction while eval_isolated is in flight!
                            {
                                let mut inner = mgr_evict.shared.inner.lock();
                                inner.targets.remove_non_primary("SUB-EVICTED");
                            }
                            sub_done_srv.notify_waiters();
                            json!({
                                "id": id,
                                "result": {
                                    "result": {
                                        "type": "string",
                                        "value": json!({
                                            "state": "cdp_click",
                                            "x": 120,
                                            "y": 140,
                                            "url": "https://dl.1fichier.com/step2"
                                        }).to_string()
                                    }
                                }
                            })
                        } else {
                            // SUB-UNTRUSTED stays in allowed map but reports untrusted domain
                            sub_done_srv.notify_waiters();
                            json!({
                                "id": id,
                                "result": {
                                    "result": {
                                        "type": "string",
                                        "value": json!({
                                            "state": "cdp_click",
                                            "x": 120,
                                            "y": 140,
                                            "url": "https://evil.example/clickjack"
                                        }).to_string()
                                    }
                                }
                            })
                        }
                    }
                    "Input.dispatchMouseEvent" => {
                        me_srv.lock().push(sid.to_string());
                        json!({ "id": id, "result": {} })
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/flow-toctou");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        let stop = Arc::new(Notify::new());
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.session_seq = 6;
            inner.targets.set_primary("MAIN-1", Some("SID-MAIN"));
            inner.context.auto_advance = true;
            inner.next_poll_interval = Duration::from_millis(450);
            inner
                .targets
                .promote_allowed_step("SUB-EVICTED", Some("SID-EVICTED"));
            inner
                .targets
                .promote_allowed_step("SUB-UNTRUSTED", Some("SID-UNTRUSTED"));
            inner.flow_stop = stop.clone();
        }

        mgr.spawn_flow_assistant(6, stop.clone());
        tokio::time::timeout(Duration::from_secs(2), sub_eval_done.notified())
            .await
            .expect("flow assistant tick must evaluate sub targets");
        tokio::time::sleep(Duration::from_millis(80)).await;
        stop.notify_waiters();

        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(
                inner.targets.primary_id(),
                "MAIN-1",
                "evicted/untrusted sub-target must NEVER promote to primary_target_id"
            );
            assert_eq!(inner.flow_step_count, 0, "must NOT execute flow click step");
        }
        assert!(
            mouse_events.lock().is_empty(),
            "evicted/untrusted sub-target must NEVER dispatch CdpClick mouse events"
        );
        cdp.close().await;
    }

    #[tokio::test]
    async fn navigate_existing_closes_old_target_and_cleans_tracking_when_navigate_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let closed_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let ct_srv = closed_targets.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("");
                let sid = req.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                let resp = match method {
                    "Page.navigate" if sid == "SID-OLD" => json!({
                        "id": id,
                        "error": { "code": -32000, "message": "Target crashed" }
                    }),
                    "Target.createTarget" => json!({
                        "id": id,
                        "result": { "targetId": "TID-NEW" }
                    }),
                    "Target.attachToTarget" => json!({
                        "id": id,
                        "result": { "sessionId": "SID-NEW" }
                    }),
                    "Target.closeTarget" => {
                        if let Some(t) = req["params"]["targetId"].as_str() {
                            ct_srv.lock().push(t.to_string());
                        }
                        json!({ "id": id, "result": {} })
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/nav-existing");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.headless_mode = true;
            let (tok, _) = inner.targets.begin_primary_bind("TID-OLD").unwrap();
            inner
                .targets
                .finish_primary_bind("TID-OLD", "SID-OLD".into(), tok);
            inner
                .unwrap_flag_script_ids
                .insert("SID-OLD".into(), "1".into());
            inner.guard_script_ids.insert("SID-OLD".into(), "2".into());
        }

        assert!(
            mgr.navigate_existing("https://example.com/file", false)
                .await
        );
        tokio::time::sleep(Duration::from_millis(60)).await;

        assert!(
            closed_targets.lock().contains(&"TID-OLD".to_string()),
            "navigate_existing must close old target TID-OLD after creating TID-NEW"
        );
        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(inner.targets.primary_id(), "TID-NEW");
            assert_eq!(inner.targets.primary_session(), "SID-NEW");
            assert!(!inner.targets.is_allowed_page("TID-OLD"));
            assert!(!inner.targets.is_configured("TID-OLD"));
            assert!(inner.targets.is_allowed_page("TID-NEW"));
            assert!(!inner.unwrap_flag_script_ids.contains_key("SID-OLD"));
            assert!(!inner.guard_script_ids.contains_key("SID-OLD"));
        }
        cdp.close().await;
    }

    #[tokio::test]
    async fn single_slot_contention_retry_failure_resets_activity_from_streaming_to_probing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].as_u64().unwrap();
                let method = req["method"].as_str().unwrap();
                let resp = match method {
                    "Storage.getCookies" => json!({ "id": id, "result": { "cookies": [] } }),
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .unwrap();
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/slot-fail-probing");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.event_tx = Some(tx);
            inner.session_seq = 1;
            inner.context.orig_url = "https://fileq.net/retryfail".into();
            inner.context.auto_advance = false;
            inner.last_activity.active = true;
            inner.last_activity.state = "streaming".into();
        }

        let ctx = mgr.shared.inner.lock().context.clone();
        let mgr_task = mgr.clone();
        let handle = tokio::spawn(async move {
            mgr_task
                .handle_preintercept_download(
                    "https://s2.fileq.net/d/1234567890ab/retryfail.zip".into(),
                    HashMap::new(),
                    ctx,
                    "https://fileq.net/retryfail".into(),
                    DEFAULT_CAPTURE_USER_AGENT.into(),
                    1,
                    0,
                    "REQ-SLOT-FAIL".into(),
                    true,
                    Some(CdpResponseClassification {
                        is_download: true,
                        filename: "retryfail.zip".into(),
                        content_length: 1024 * 1024,
                        supports_range: true,
                    }),
                    None,
                )
                .await;
        });

        let mut saw_probing = false;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .ok()
            .flatten()
        {
            match ev {
                CaptureEvent::PreInterceptDownload { verdict_tx, .. } => {
                    let _ = verdict_tx.send(PreInterceptVerdict::SlotContention {
                        reason: "HTTP 503 slot busy".into(),
                    });
                }
                CaptureEvent::PreInterceptRetry {
                    verdict_tx: Some(vtx),
                    ..
                } => {
                    let _ = vtx.send(PreInterceptVerdict::Rejected {
                        reason: "token expired".into(),
                    });
                }
                CaptureEvent::Activity(act) if act.active && act.state == "probing" => {
                    saw_probing = true;
                    break;
                }
                _ => {}
            }
        }
        handle.await.unwrap();
        assert!(
            saw_probing,
            "failed single-slot contention retry must emit probing activity so UI is not stuck in streaming"
        );
        assert_eq!(mgr.shared.inner.lock().last_activity.state, "probing");
        cdp.close().await;
    }
}
