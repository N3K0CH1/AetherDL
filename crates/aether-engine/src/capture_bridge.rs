// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Guided Chromium CDP browser capture wiring: sticky proxy route affinity,
//! live Fetch pre-intercept verdict handoff (including Fileq single-slot contention
//! recovery), fallback `webkit` browser-stream download cards, CAPTCHA alerts,
//! cooldown recording/auto-rotation, and ad-shortener unwrapping.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aether_capture::policy::{
    is_ad_shortener_url, mark_preintercept_bypass, should_keep_browser_stream,
    should_use_hidden_first,
};
use aether_capture::{
    CaptureActivity, CaptureEvent, CaptureSessionRequest, DownloadHandoffCallback,
    PreInterceptInfo, PreInterceptVerdict as CapturePreInterceptVerdict,
    clear_browser_cookie_cache, clear_capture_cookies, validate_capture_target_url,
};
use aether_core::fs_io::{part_path, safe_replace, safe_unlink, win_long_fs_path};
use aether_core::models::{DownloadItem, DownloadStatus, RouteSpec, infer_category, unix_now_f64};
use aether_core::proxy::{DUAL_STACK_DIRECT_IDS, is_debrid_cdn_url};
use aether_core::quotas::host_key_from_url;
use aether_core::security::{is_internal_url, is_loopback_url, sanitize_filename};
use aether_net::archives::is_extractable_archive_name;
use aether_net::client::{
    HttpClientConfig, ProbeResult, RedirectHopGuard, get_or_build_http_client, probe_http,
    probe_http_with_client_guarded,
};
use aether_net::{CancelToken, NetError};
use anyhow::Result;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::archives_ctrl::{ExtractOutcome, PostExtractDecision};
use crate::manager::{
    ActiveTaskGuard, AetherEngine, CaptureSessionMeta, ExitSignal, clean_route_label,
    normalized_filename_key, normalized_save_dir_key, normalized_save_dir_key_cached,
    safe_delete_contained_path, scrub_url_for_log, unique_filename_avoiding_set,
};
use crate::{CaptureOpenOutcome, EngineEvent};

const MAX_CAPTURE_PROXY_ROTATIONS: u32 = 3;
const DOWNLOAD_HANDOFF_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct ClaimedBrowserStreamFinish {
    dl_id: String,
    save_dir: PathBuf,
    desired_name: String,
    staging_path: PathBuf,
    total_bytes: u64,
    run_id: u64,
    cancel_tok: CancelToken,
    prior_exits: Vec<ExitSignal>,
    task_guard: ActiveTaskGuard,
}

impl AetherEngine {
    /// Register the `Browser.downloadWillBegin` HTTP probe-and-handoff callback on
    /// [`CaptureSessionManager`] using a `Weak` self-reference (zero `Arc` cycle).
    pub(crate) fn install_capture_download_handoff_callback(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let cb: DownloadHandoffCallback = Arc::new(move |info: PreInterceptInfo| {
            let weak = weak.clone();
            Box::pin(async move {
                let Some(eng) = weak.upgrade() else {
                    return false;
                };
                eng.handle_download_will_begin_handoff(info).await
            })
        });
        self.capture.set_download_handoff_callback(Some(cb));
    }

    /// Probe a download that bypassed `Fetch` pre-intercept and reached `Browser.downloadWillBegin`.
    /// Respects the transfer's assigned `RouteSpec`, `always_proxy`, SSRF rules, and captured
    /// cookies; if the server responds with `status < 400`, `!is_html`, and `supports_range`,
    /// enqueues/upgrades the transfer onto the native multi-chunk HTTP engine and returns `true`
    /// so Chromium cancels its single-stream download.
    pub(crate) async fn handle_download_will_begin_handoff(
        self: &Arc<Self>,
        info: PreInterceptInfo,
    ) -> bool {
        if self.shutting_down.load(Ordering::Acquire) {
            return false;
        }
        let target_url = info.url.trim();
        let low = target_url.to_ascii_lowercase();
        if !(low.starts_with("http://") || low.starts_with("https://")) {
            return false;
        }
        // Single-connection hosters with strict single-use tokens must remain in Chromium's
        // browser stream unless premium multi-chunk or Debrid CDN overrides it.
        if should_keep_browser_stream(&info.orig_url, target_url, info.premium_multi_chunk) {
            return false;
        }
        // SSRF defense: remote pages must never probe internal/loopback targets
        if is_internal_url(target_url) && !is_loopback_url(&info.orig_url) {
            warn!(
                url = %scrub_url_for_log(target_url),
                "Blocked internal/loopback Browser.downloadWillBegin probe target"
            );
            return false;
        }

        // Snapshot `capture_meta` and verify session freshness BEFORE awaiting `probe_http`
        // so cancelled or superseded sessions abort immediately without probing.
        if info.session_seq != self.capture.session_seq() {
            return false;
        }
        let Some(meta) = self.capture_meta.lock().clone() else {
            return false;
        };
        if meta.orig_url != info.orig_url {
            return false;
        }

        let settings = self.settings.read().clone();
        let always_proxy = settings.proxy_mode.eq_ignore_ascii_case("always_proxy");
        let bypass_debrid = settings.proxy_bypass_debrid;
        let allow_unproxied_always =
            is_loopback_url(target_url) || (bypass_debrid && is_debrid_cdn_url(target_url));

        let route = if !info.route_id.trim().is_empty() && info.route_id != "direct" {
            match self.select_capture_route(&settings, target_url, &info.route_id, None) {
                Ok(r) => r,
                Err(_) => return false,
            }
        } else if always_proxy && !allow_unproxied_always {
            match self.select_capture_route(&settings, target_url, "", None) {
                Ok(r) => r,
                Err(_) => return false,
            }
        } else {
            RouteSpec::direct()
        };

        if always_proxy && route.proxy_url.is_none() && !allow_unproxied_always {
            return false;
        }

        // Build headers carrying Referer, User-Agent, and captured cookies
        let mut probe_headers = info.headers.clone();
        if !info.referer.trim().is_empty()
            && !probe_headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("referer"))
        {
            probe_headers.insert("Referer".into(), info.referer.clone());
        }
        if !info.user_agent.trim().is_empty()
            && !probe_headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("user-agent"))
        {
            probe_headers.insert("User-Agent".into(), info.user_agent.clone());
        }
        if !info.cookie_header.trim().is_empty() {
            probe_headers.retain(|k, _| !k.eq_ignore_ascii_case("cookie"));
            probe_headers.insert("Cookie".into(), info.cookie_header.clone());
        } else if !probe_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("cookie"))
            && let Some(ck) = self
                .load_cookie_header_for_url(target_url, true, &settings)
                .await
        {
            probe_headers.insert("Cookie".into(), ck);
        }

        let probe_res = if always_proxy && route.proxy_url.is_none() {
            let mut cfg = HttpClientConfig::for_target(
                target_url,
                route.proxy_url.as_deref(),
                route.local_address.as_deref(),
            );
            cfg.connect_timeout = Duration::from_secs(8);
            cfg.read_timeout = Some(Duration::from_secs(10));
            cfg.chrome_tls = true;
            cfg.user_agent = probe_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.clone());
            let Ok(client) = get_or_build_http_client(&cfg) else {
                return false;
            };
            let hop_guard_fn = move |hop: &str| -> std::result::Result<(), String> {
                if is_loopback_url(hop) || (bypass_debrid && is_debrid_cdn_url(hop)) {
                    Ok(())
                } else {
                    Err(format!(
                        "Always Use Proxy Pool blocked unproxied redirect hop to {hop}"
                    ))
                }
            };
            let hop_guard: Option<RedirectHopGuard<'_>> =
                Some(&hop_guard_fn as RedirectHopGuard<'_>);
            match tokio::time::timeout(
                DOWNLOAD_HANDOFF_PROBE_TIMEOUT,
                probe_http_with_client_guarded(
                    &client,
                    target_url,
                    &probe_headers,
                    cfg.proxy_url.as_deref(),
                    true,
                    hop_guard,
                ),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => return false,
            }
        } else {
            match tokio::time::timeout(
                DOWNLOAD_HANDOFF_PROBE_TIMEOUT,
                probe_http(
                    target_url,
                    &probe_headers,
                    route.proxy_url.as_deref(),
                    route.local_address.as_deref(),
                ),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => return false,
            }
        };

        let Ok(probe) = probe_res else {
            return false;
        };

        if !(200..400).contains(&probe.status_code)
            || !probe.supports_range
            || probe.is_html
            || probe.challenge_detected.is_some()
        {
            return false;
        }
        if self.shutting_down.load(Ordering::Acquire) {
            return false;
        }

        let final_url = if !probe.final_url.trim().is_empty() {
            probe.final_url.clone()
        } else {
            target_url.to_string()
        };
        if should_keep_browser_stream(&info.orig_url, &final_url, info.premium_multi_chunk) {
            return false;
        }
        if is_internal_url(&final_url) && !is_loopback_url(&info.orig_url) {
            return false;
        }
        if !probe.resolved_cookie_header.trim().is_empty() {
            probe_headers.retain(|k, _| !k.eq_ignore_ascii_case("cookie"));
            probe_headers.insert("Cookie".into(), probe.resolved_cookie_header.clone());
        }

        let best_filename = if !info.filename.trim().is_empty()
            && !info.filename.trim().eq_ignore_ascii_case("download")
        {
            info.filename.clone()
        } else if !probe.filename.trim().is_empty() {
            probe.filename.clone()
        } else {
            "download".into()
        };

        // Re-verify session freshness & active capture metadata right before handing off so
        // cancellation or supersession during `probe_http` never starts a stale native download.
        let session_fresh = !self.shutting_down.load(Ordering::Acquire)
            && info.session_seq == self.capture.session_seq()
            && self
                .capture_meta
                .lock()
                .as_ref()
                .is_some_and(|cur| cur.orig_url == info.orig_url);
        if !session_fresh {
            return false;
        }

        // Cancel Chromium's browser download socket BEFORE spawning native HTTP workers so
        // single-slot / strict connection-limit hosters do not collide.
        if !self
            .capture
            .cancel_browser_download_for_handoff(&info.guid, info.session_seq)
            .await
        {
            return false;
        }
        let still_fresh = !self.shutting_down.load(Ordering::Acquire)
            && info.session_seq == self.capture.session_seq()
            && self
                .capture_meta
                .lock()
                .as_ref()
                .is_some_and(|cur| cur.orig_url == info.orig_url);
        if !still_fresh {
            return false;
        }

        let launched = self
            .enqueue_captured_http_download(
                &meta,
                final_url,
                best_filename,
                probe_headers,
                info.host_key,
                route.route_id,
                Some(&probe),
                None,
            )
            .await;

        launched.is_some()
    }

    /// Open a guided browser capture session for `url` (optionally replacing an existing
    /// `download_id` or resolving a staged `grabbed_id`), honoring sticky proxy affinity
    /// and `always_proxy` fail-closed rules.
    pub async fn open_capture_for_url(
        self: &Arc<Self>,
        url: &str,
        download_id_opt: Option<&str>,
        grabbed_id_opt: Option<&str>,
    ) -> CaptureOpenOutcome {
        self.open_capture_internal(url, download_id_opt, grabbed_id_opt, None, true, None, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_capture_internal(
        self: &Arc<Self>,
        raw_url: &str,
        download_id_opt: Option<&str>,
        grabbed_id_opt: Option<&str>,
        excluded_routes_override: Option<HashSet<String>>,
        reset_rotation_state: bool,
        unwrap_mode_override: Option<bool>,
        skip_preintercept_override: Option<bool>,
    ) -> CaptureOpenOutcome {
        if self.shutting_down.load(Ordering::Acquire) {
            return CaptureOpenOutcome {
                opened: false,
                route_id: String::new(),
                error: Some("Application is shutting down.".into()),
            };
        }
        let cap_url = raw_url.trim().to_string();
        if let Err(e) = validate_capture_target_url(&cap_url, &cap_url) {
            return CaptureOpenOutcome {
                opened: false,
                route_id: String::new(),
                error: Some(e.to_string()),
            };
        }

        let settings = self.settings.read().clone();
        let mut err_hint = String::new();
        let mut save_dir = PathBuf::from(&settings.download_dir);
        let mut pref_route_id = String::new();
        let mut skip_preintercept = false;
        let mut stale_resolved_url = String::new();

        if let Some(gid) = grabbed_id_opt {
            let list = self.grabbed.read();
            if let Some(g) = list.iter().find(|x| x.id == gid) {
                if !g.error.is_empty() {
                    err_hint = g.error.clone();
                }
                if !g.save_dir.trim().is_empty() {
                    save_dir = PathBuf::from(&g.save_dir);
                }
                if settings.proxy_capture_affinity && !g.route_id.is_empty() {
                    pref_route_id = g.route_id.clone();
                }
            }
        }

        if let Some(did) = download_id_opt {
            let map = self.downloads.read();
            if let Some(d) = map.get(did) {
                if err_hint.is_empty() && !d.error.is_empty() {
                    err_hint = d.error.clone();
                }
                if !d.save_dir.trim().is_empty() {
                    save_dir = PathBuf::from(&d.save_dir);
                }
                if settings.proxy_capture_affinity
                    && pref_route_id.is_empty()
                    && !d.route_id.is_empty()
                {
                    pref_route_id = d.route_id.clone();
                }
                if d.quality_label == "Captured" {
                    if !d.resolved_url.is_empty() {
                        stale_resolved_url = d.resolved_url.clone();
                    } else {
                        skip_preintercept = true;
                    }
                }
            }
        }

        // Select sticky capture proxy route (respecting always_proxy fail-closed)
        let route = match self.select_capture_route(
            &settings,
            &cap_url,
            &pref_route_id,
            excluded_routes_override.as_ref(),
        ) {
            Ok(r) => r,
            Err(msg) => {
                let clean = self.redact_error(&msg, None);
                if !self.shutting_down.load(Ordering::Acquire) {
                    self.emit_toast("error", "Capture Proxy Error", clean.clone(), false, "");
                }
                return CaptureOpenOutcome {
                    opened: false,
                    route_id: String::new(),
                    error: Some(clean),
                };
            }
        };

        // Keep grabbed item's displayed route badge in sync with capture browser's actual route
        if let Some(gid) = grabbed_id_opt {
            let new_label = clean_route_label(&route.route_id, &route.label);
            let mut changed = false;
            {
                let mut list = self.grabbed.write();
                if let Some(g) = list.iter_mut().find(|x| x.id == gid)
                    && (g.route_id != route.route_id || g.route_label != new_label)
                {
                    g.route_id = route.route_id.clone();
                    g.route_label = new_label;
                    changed = true;
                }
            }
            if changed {
                self.emit_grabber_updated();
            }
        }

        if !stale_resolved_url.is_empty() {
            mark_preintercept_bypass(&stale_resolved_url);
        }

        let rot_key = grabbed_id_opt
            .or(download_id_opt)
            .unwrap_or(cap_url.as_str())
            .to_string();
        if reset_rotation_state {
            let mut rot = self.capture_rot_state.lock();
            if rot.len() >= 128
                && let Some(k) = rot.keys().next().cloned()
            {
                rot.remove(&k);
                self.capture_cooled_routes.lock().remove(&k);
            }
            let mut init_set = HashSet::new();
            init_set.insert(route.route_id.clone());
            rot.insert(rot_key.clone(), (init_set, 0));
            self.capture_cooled_routes.lock().remove(&rot_key);
        }

        let unwrap_mode = unwrap_mode_override.unwrap_or_else(|| is_ad_shortener_url(&cap_url));
        let skip_preintercept = skip_preintercept_override.unwrap_or(skip_preintercept);
        let hidden_first = should_use_hidden_first(&cap_url, &err_hint);

        let meta = CaptureSessionMeta {
            orig_url: cap_url.clone(),
            save_dir: save_dir.clone(),
            replace_download_id: download_id_opt.map(str::to_string),
            grabbed_id: grabbed_id_opt.map(str::to_string),
            route_id: route.route_id.clone(),
            route_label: clean_route_label(&route.route_id, &route.label),
            unwrap_mode,
            skip_preintercept,
        };
        let prev_meta = self.capture_meta.lock().replace(meta.clone());

        let mut req = CaptureSessionRequest::new(cap_url.clone());
        req.preferred_browser = settings.capture_browser.clone();
        req.save_dir = save_dir;
        req.hidden_first = hidden_first;
        req.auto_advance = settings.capture_auto_advance;
        req.unwrap_mode = unwrap_mode;
        req.skip_preintercept = skip_preintercept;
        req.premium_multi_chunk = settings.premium_multi_chunk;
        req.route = route.clone();

        let seq_before = self.capture.session_seq();
        match self.capture.start_capture(req).await {
            Ok(rx) => {
                if self.shutting_down.load(Ordering::Acquire) {
                    self.capture.shutdown().await;
                    self.drain_abandoned_browser_streams(
                        "Browser capture interrupted by shutdown.",
                        true,
                    );
                    return CaptureOpenOutcome {
                        opened: false,
                        route_id: route.route_id,
                        error: Some("Application is shutting down.".into()),
                    };
                }
                self.spawn_capture_event_bridge(rx, meta);
                CaptureOpenOutcome {
                    opened: true,
                    route_id: route.route_id,
                    error: None,
                }
            }
            Err(e) => {
                let shutting_down = self.shutting_down.load(Ordering::Acquire);
                if self.capture.session_seq() == seq_before {
                    // `start_capture` failed before replacing an already-running session:
                    // restore its metadata so `Browser.downloadWillBegin` handoff stays intact.
                    *self.capture_meta.lock() = prev_meta;
                }
                if shutting_down
                    || (self.capture.session_seq() != seq_before
                        && !self.capture.has_active_stream())
                {
                    self.drain_abandoned_browser_streams(
                        if shutting_down {
                            "Browser capture interrupted by shutdown."
                        } else {
                            "Browser capture failed to start replacement session before download completed."
                        },
                        shutting_down,
                    );
                }
                let clean = self.redact_error(&e.to_string(), None);
                if !shutting_down {
                    self.emit_toast("error", "Capture Browser Error", clean.clone(), false, "");
                }
                CaptureOpenOutcome {
                    opened: false,
                    route_id: route.route_id,
                    error: Some(clean),
                }
            }
        }
    }

    fn select_capture_route(
        &self,
        settings: &aether_core::models::AppSettings,
        url: &str,
        pref_route_id: &str,
        excluded_override: Option<&HashSet<String>>,
    ) -> std::result::Result<RouteSpec, String> {
        let mode = settings.proxy_mode.trim().to_ascii_lowercase();
        if mode == "off" || (!settings.proxy_capture_affinity && mode != "always_proxy") {
            return Ok(RouteSpec::direct());
        }

        let hk = host_key_from_url(url);
        let mut excluded: HashSet<String> = excluded_override.cloned().unwrap_or_default();
        // Exclude dual-stack local_address routes for Chromium (browser uses direct or proxy server)
        for ds in ["direct_ipv4", "direct_ipv6"] {
            excluded.insert(ds.into());
        }
        let pref = if settings.proxy_capture_affinity
            && !pref_route_id.is_empty()
            && !DUAL_STACK_DIRECT_IDS.contains(&pref_route_id)
        {
            Some(pref_route_id)
        } else {
            None
        };
        let quality_hint = if is_debrid_cdn_url(url) {
            "Debrid Direct"
        } else {
            ""
        };
        let route = self
            .proxies
            .pick_route(
                settings,
                &self.quotas,
                url,
                &hk,
                quality_hint,
                &excluded,
                pref,
            )
            .map_err(|e| e.to_string())?;
        if DUAL_STACK_DIRECT_IDS.contains(&route.route_id.as_str()) {
            Ok(RouteSpec::direct())
        } else {
            Ok(route)
        }
    }

    pub(crate) fn spawn_capture_event_bridge(
        self: &Arc<Self>,
        mut rx: mpsc::UnboundedReceiver<CaptureEvent>,
        meta: CaptureSessionMeta,
    ) {
        let Some(rt) = self.runtime_handle() else {
            warn!(
                "spawn_capture_event_bridge called without a Tokio runtime handle; skipping capture bridge"
            );
            return;
        };
        let my_gen = self.capture_bridge_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let my_session_seq = self.capture.session_seq();
        let eng = Arc::clone(self);
        let rt_bridge = rt.clone();
        let handle = rt.spawn(async move {
            let mut last_preintercept_dl_id: Option<String> = None;
            while let Some(ev) = rx.recv().await {
                if eng.shutting_down.load(Ordering::Acquire) {
                    break;
                }
                match ev {
                    CaptureEvent::Activity(act) => {
                        if eng.capture_bridge_gen.load(Ordering::Acquire) == my_gen {
                            eng.emit(EngineEvent::CaptureUpdated(act));
                        }
                    }
                    CaptureEvent::PreInterceptDownload {
                        url,
                        filename,
                        referer,
                        user_agent,
                        cookie_header,
                        headers,
                        host_key,
                        route_id,
                        verdict_tx,
                    } => {
                        let mut attempt_meta = meta.clone();
                        attempt_meta.replace_download_id = meta
                            .replace_download_id
                            .clone()
                            .or_else(|| last_preintercept_dl_id.clone());
                        if let Some(id) = eng
                            .handle_preintercept_download(
                                &attempt_meta,
                                url,
                                filename,
                                referer,
                                user_agent,
                                cookie_header,
                                headers,
                                host_key,
                                route_id,
                                Some(verdict_tx),
                            )
                            .await
                        {
                            last_preintercept_dl_id = Some(id);
                        }
                    }
                    CaptureEvent::PreInterceptRetry {
                        url,
                        filename,
                        referer,
                        user_agent,
                        cookie_header,
                        headers,
                        host_key,
                        route_id,
                        verdict_tx,
                    } => {
                        let safe_url = scrub_url_for_log(&url);
                        info!(url = %safe_url, "Re-enqueueing native captured download after slot release");
                        let mut attempt_meta = meta.clone();
                        attempt_meta.replace_download_id = meta
                            .replace_download_id
                            .clone()
                            .or_else(|| last_preintercept_dl_id.clone());
                        if let Some(id) = eng
                            .handle_preintercept_download(
                                &attempt_meta,
                                url,
                                filename,
                                referer,
                                user_agent,
                                cookie_header,
                                headers,
                                host_key,
                                route_id,
                                verdict_tx,
                            )
                            .await
                        {
                            last_preintercept_dl_id = Some(id);
                        }
                    }
                    CaptureEvent::BrowserStreamStarted {
                        guid,
                        url,
                        filename,
                        total_bytes,
                        headers,
                        host_key,
                        route_id,
                    } => {
                        let mut attempt_meta = meta.clone();
                        if attempt_meta.replace_download_id.is_none() {
                            attempt_meta.replace_download_id = last_preintercept_dl_id.take();
                        }
                        eng.handle_browser_stream_started(
                            &attempt_meta,
                            guid,
                            url,
                            filename,
                            total_bytes,
                            headers,
                            host_key,
                            route_id,
                        );
                    }
                    CaptureEvent::BrowserStreamProgress {
                        guid,
                        received_bytes,
                        total_bytes,
                        speed_bps,
                    } => {
                        eng.handle_browser_stream_progress(
                            &guid,
                            received_bytes,
                            total_bytes,
                            speed_bps,
                        );
                    }
                    CaptureEvent::BrowserStreamFinished {
                        guid,
                        staging_path,
                        filename,
                        total_bytes,
                    } => {
                        if let Some(claimed) = eng.claim_browser_stream_finish(
                            &guid,
                            staging_path,
                            filename,
                            total_bytes,
                        ) {
                            let eng_fin = Arc::clone(&eng);
                            rt_bridge.spawn(async move {
                                eng_fin.finish_claimed_browser_stream(claimed).await;
                            });
                        }
                    }
                    CaptureEvent::BrowserStreamFailed { guid, error } => {
                        eng.handle_browser_stream_failed(&guid, &error);
                    }
                    CaptureEvent::CaptchaRequired { host, message, .. } => {
                        let msg = if message.trim().is_empty() {
                            format!(
                                "Complete human verification for {host} in the browser window; AetherDL will capture the download automatically."
                            )
                        } else {
                            message
                        };
                        eng.emit_toast(
                            "warning",
                            "Verification Required",
                            msg,
                            true,
                            "reveal_capture",
                        );
                    }
                    CaptureEvent::CooldownDetected {
                        orig_url,
                        host_key,
                        wait_seconds,
                        message,
                        ..
                    } => {
                        eng.handle_capture_cooldown(
                            &meta,
                            &orig_url,
                            &host_key,
                            wait_seconds,
                            &message,
                        )
                        .await;
                    }
                    CaptureEvent::UnwrappedUrl { url } => {
                        let safe_url = scrub_url_for_log(&url);
                        info!(url = %safe_url, "Capture unwrapped ad-shortener destination");
                        if let Some(ref gid) = meta.grabbed_id {
                            eng.grabber_remove_item(gid);
                        }
                        eng.grab_links_from_text(&url, None);
                    }
                    CaptureEvent::Completed(res) => {
                        debug!(file = %res.filename, "Capture session completed");
                        if let Some(ref gid) = meta.grabbed_id {
                            eng.grabber_remove_item(gid);
                        }
                    }
                    CaptureEvent::Cancelled => {
                        let shutdown = eng.shutting_down.load(Ordering::Acquire);
                        if shutdown || eng.capture_bridge_gen.load(Ordering::Acquire) == my_gen {
                            eng.drain_abandoned_browser_streams(
                                if shutdown {
                                    "Browser capture interrupted by shutdown."
                                } else {
                                    "Browser capture session was cancelled before download completed."
                                },
                                shutdown,
                            );
                            if !shutdown {
                                eng.emit(EngineEvent::CaptureUpdated(CaptureActivity::default()));
                            }
                        }
                        break;
                    }
                    CaptureEvent::Error(err) => {
                        let clean = eng.redact_error(&err, None);
                        warn!(error = %clean, "Capture session error");
                        eng.emit_toast("error", "Capture Failed", clean, false, "");
                    }
                }
            }

            // Ensure no in-flight browser-stream cards can stick forever in `Downloading` if the
            // capture session channel closes unexpectedly or during shutdown, while preventing
            // a superseded bridge from draining a newer capture session's live browser streams.
            let shutdown = eng.shutting_down.load(Ordering::Acquire);
            if shutdown
                || (eng.capture_bridge_gen.load(Ordering::Acquire) == my_gen
                    && eng.capture.session_seq() == my_session_seq
                    && !eng.capture.has_active_stream())
            {
                eng.drain_abandoned_browser_streams(
                    if shutdown {
                        "Browser capture interrupted by shutdown."
                    } else {
                        "Browser capture session closed unexpectedly before download completed."
                    },
                    shutdown,
                );
            }
        });
        let mut handles = self.capture_bridge_handles.lock();
        handles.retain(|h| !h.is_finished());
        handles.push(handle);
    }

    /// Drain all still-tracked `browser_stream_ids` and transition any still-`Downloading`
    /// browser-stream items to `Paused` (on shutdown) or `Failed` (on cancel/unexpected close).
    pub(crate) fn drain_abandoned_browser_streams(&self, reason: &str, as_paused: bool) {
        let mut changed = false;
        let mut tokens_to_clean: Vec<(String, u64)> = Vec::new();
        {
            let mut map = self.downloads.write();
            let drained: Vec<(String, String)> = self.coord.lock().drain_all_browser_streams();
            if drained.is_empty() {
                return;
            }
            for (_, dl_id) in drained {
                if let Some(it) = map.get_mut(&dl_id) {
                    if it.status == DownloadStatus::Downloading {
                        let cur_rid = self.coord.lock().current_worker_run_id(&dl_id);
                        if let Some(rid) = cur_rid {
                            tokens_to_clean.push((dl_id.clone(), rid));
                        }
                        it.status = if as_paused {
                            DownloadStatus::Paused
                        } else {
                            DownloadStatus::Failed
                        };
                        it.speed_bps = 0.0;
                        it.eta_seconds = 0;
                        it.error = reason.to_string();
                        self.persist_download(it, false);
                        changed = true;
                    }
                } else {
                    let cur_rid = self.coord.lock().current_worker_run_id(&dl_id);
                    if let Some(rid) = cur_rid {
                        tokens_to_clean.push((dl_id, rid));
                    }
                }
            }
        }
        for (dl_id, rid) in tokens_to_clean {
            self.cleanup_worker_tokens(&dl_id, rid);
        }
        if changed && !(as_paused && self.shutting_down.load(Ordering::Acquire)) {
            self.emit_downloads_updated(true);
        }
    }

    fn has_live_active_task(&self, id: &str) -> bool {
        self.coord.lock().has_live_active_task(id)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_preintercept_download(
        self: &Arc<Self>,
        meta: &CaptureSessionMeta,
        resolved_url: String,
        filename: String,
        referer: String,
        user_agent: String,
        cookie_header: String,
        mut headers: HashMap<String, String>,
        host_key: String,
        route_id: String,
        verdict_tx: Option<oneshot::Sender<CapturePreInterceptVerdict>>,
    ) -> Option<String> {
        if !referer.trim().is_empty() {
            headers.insert("Referer".into(), referer);
        }
        if !user_agent.trim().is_empty() {
            headers.insert("User-Agent".into(), user_agent);
        }
        if !cookie_header.trim().is_empty() {
            headers.insert("Cookie".into(), cookie_header);
        }

        self.enqueue_captured_http_download(
            meta,
            resolved_url,
            filename,
            headers,
            host_key,
            route_id,
            None,
            verdict_tx,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn enqueue_captured_http_download(
        self: &Arc<Self>,
        meta: &CaptureSessionMeta,
        resolved_url: String,
        filename: String,
        headers: HashMap<String, String>,
        host_key: String,
        route_id: String,
        probe_hint: Option<&ProbeResult>,
        verdict_tx: Option<oneshot::Sender<CapturePreInterceptVerdict>>,
    ) -> Option<String> {
        if self.shutting_down.load(Ordering::Acquire) {
            if let Some(tx) = verdict_tx {
                let _ = tx.send(CapturePreInterceptVerdict::Rejected {
                    reason: "engine shutting down".into(),
                });
            }
            return None;
        }
        let Some(rt) = self.runtime_handle() else {
            warn!("enqueue_captured_http_download called without a Tokio runtime handle");
            if let Some(tx) = verdict_tx {
                let _ = tx.send(CapturePreInterceptVerdict::Rejected {
                    reason: "engine runtime unavailable".into(),
                });
            }
            return None;
        };

        let settings = self.settings.read().clone();
        let eff_hk = if !host_key.is_empty() {
            host_key
        } else {
            let h1 = host_key_from_url(&meta.orig_url);
            if h1.is_empty() {
                host_key_from_url(&resolved_url)
            } else {
                h1
            }
        };
        let eff_route_id = if route_id.is_empty() {
            meta.route_id.clone()
        } else {
            route_id
        };
        let eff_route_label = clean_route_label(&eff_route_id, &meta.route_label);
        let safe_name = sanitize_filename(if filename.trim().is_empty() {
            "download"
        } else {
            filename.trim()
        });

        // If replacing an existing item that still owns a BitTorrent GID, park it in `Paused`
        // (never publishing an intermediate `Queued` state) and remove the old torrent handle
        // BEFORE atomically transitioning directly to `Downloading` + registering the worker.
        // Loop up to 3 times so a concurrent re-assignment of `torrent_gid` while awaiting
        // `torrents.remove` is also re-parked and removed before `can_replace` succeeds.
        let mut dir_cache: HashMap<String, String> = {
            let mut distinct: HashSet<String> = {
                let map = self.downloads.read();
                map.values().map(|d| d.save_dir.clone()).collect()
            };
            distinct.insert(meta.save_dir.to_string_lossy().into_owned());
            let mut c = HashMap::with_capacity(distinct.len());
            for sd in distinct {
                c.insert(sd.clone(), normalized_save_dir_key(Path::new(&sd)));
            }
            c
        };

        let mut park_attempts = 0u8;
        let (dl_id, old_resolved_url, reg) = loop {
            let parked_torrent_gid = {
                let mut map = self.downloads.write();
                if self.shutting_down.load(Ordering::Acquire) {
                    drop(map);
                    if let Some(tx) = verdict_tx {
                        let _ = tx.send(CapturePreInterceptVerdict::Rejected {
                            reason: "engine shutting down".into(),
                        });
                    }
                    return None;
                }
                if park_attempts < 3
                    && let Some(ref replace_id) = meta.replace_download_id
                    && let Some(existing) = map.get_mut(replace_id)
                    && matches!(
                        existing.status,
                        DownloadStatus::Paused | DownloadStatus::Failed | DownloadStatus::Queued
                    )
                    && !self.has_live_active_task(replace_id)
                    && !existing.torrent_gid.is_empty()
                {
                    let gid = std::mem::take(&mut existing.torrent_gid);
                    existing.status = DownloadStatus::Paused;
                    self.coord.lock().torrent_gid_engines.remove(&gid);
                    self.persist_download(existing, false);
                    gid
                } else {
                    let can_replace = meta.replace_download_id.as_ref().is_some_and(|replace_id| {
                        map.get(replace_id).is_some_and(|existing| {
                            matches!(
                                existing.status,
                                DownloadStatus::Paused
                                    | DownloadStatus::Failed
                                    | DownloadStatus::Queued
                            ) && !self.has_live_active_task(replace_id)
                                && existing.torrent_gid.is_empty()
                        })
                    });
                    if can_replace && let Some(ref replace_id) = meta.replace_download_id {
                        let replace_name = if !safe_name.is_empty() && safe_name != "download" {
                            let existing_dir_str = map[replace_id].save_dir.clone();
                            let existing_dir = PathBuf::from(&existing_dir_str);
                            let dir_key =
                                normalized_save_dir_key_cached(&mut dir_cache, &existing_dir_str);
                            let name_key = normalized_filename_key(&safe_name);
                            let collides = map.values().any(|other| {
                                other.id != *replace_id
                                    && normalized_save_dir_key_cached(
                                        &mut dir_cache,
                                        &other.save_dir,
                                    ) == dir_key
                                    && normalized_filename_key(&other.filename) == name_key
                            });
                            if collides {
                                let occupied: HashSet<String> = map
                                    .values()
                                    .filter(|other| {
                                        other.id != *replace_id
                                            && normalized_save_dir_key_cached(
                                                &mut dir_cache,
                                                &other.save_dir,
                                            ) == dir_key
                                    })
                                    .map(|other| normalized_filename_key(&other.filename))
                                    .collect();
                                Some(unique_filename_avoiding_set(
                                    &existing_dir,
                                    &safe_name,
                                    &occupied,
                                ))
                            } else {
                                Some(safe_name.clone())
                            }
                        } else {
                            None
                        };
                        let mut old_resolved_url = String::new();
                        let other_owns_old_path = {
                            let existing_ref = &map[replace_id];
                            let old_dir_key = normalized_save_dir_key_cached(
                                &mut dir_cache,
                                &existing_ref.save_dir,
                            );
                            let old_name_key = normalized_filename_key(&existing_ref.filename);
                            map.values().any(|other| {
                                other.id != *replace_id
                                    && normalized_save_dir_key_cached(
                                        &mut dir_cache,
                                        &other.save_dir,
                                    ) == old_dir_key
                                    && normalized_filename_key(&other.filename) == old_name_key
                            })
                        };
                        if let Some(existing) = map.get_mut(replace_id) {
                            let probe_conflicts = probe_hint.is_some_and(|p| {
                                let etag_conflict = !p.etag.is_empty()
                                    && !existing.etag.is_empty()
                                    && p.etag != existing.etag;
                                let lm_conflict = !p.last_modified.is_empty()
                                    && !existing.last_modified.is_empty()
                                    && p.last_modified != existing.last_modified;
                                let len_conflict = p.content_length > 0
                                    && ((existing.total_bytes > 0
                                        && p.content_length != existing.total_bytes)
                                        || (existing.downloaded_bytes > 0
                                            && p.content_length < existing.downloaded_bytes));
                                let range_lost = existing.downloaded_bytes > 0 && !p.supports_range;
                                etag_conflict || lm_conflict || len_conflict || range_lost
                            });
                            let reset_transfer_state =
                                !existing.engine.eq_ignore_ascii_case("http")
                                    || replace_name.as_ref().is_some_and(|new_name| {
                                        normalized_filename_key(new_name)
                                            != normalized_filename_key(&existing.filename)
                                    })
                                    || probe_conflicts;
                            old_resolved_url =
                                std::mem::replace(&mut existing.resolved_url, resolved_url.clone());
                            if reset_transfer_state {
                                // Unlink stale `.aetherpart` BEFORE starting the new HTTP worker so it
                                // never resumes against conflicting/stale partial bytes.
                                if !other_owns_old_path {
                                    let save_root = PathBuf::from(&existing.save_dir);
                                    let old_target =
                                        save_root.join(sanitize_filename(&existing.filename));
                                    let old_part = part_path(&old_target);
                                    if let Ok(canon_root) =
                                        fs::canonicalize(win_long_fs_path(&save_root))
                                    {
                                        safe_delete_contained_path(&old_part, &canon_root, false);
                                    }
                                }
                                existing.downloaded_bytes = 0;
                                existing.total_bytes = 0;
                                existing.chunks.clear();
                                existing.etag.clear();
                                existing.last_modified.clear();
                                existing.supports_range = false;
                                existing.speed_bps = 0.0;
                                existing.upload_bps = 0.0;
                                existing.eta_seconds = 0;
                                existing.uploaded_bytes = 0;
                                existing.seeding_elapsed_secs = 0.0;
                                existing.share_ratio = 0.0;
                                existing.seeders = 0;
                                existing.peers = 0;
                                existing.is_live = false;
                                existing.live_from_start = false;
                                existing.bitrate_kbps = 0;
                                existing.password_protected = false;
                                existing.format_id = "best".into();
                                existing.container = "auto".into();
                                existing.codec = "auto".into();
                                existing.ydl_format_spec.clear();
                                // Preserves global `downloads -> coord` lock order.
                                self.coord.lock().clear_item_password(replace_id);
                            }
                            if let Some(p) = probe_hint {
                                existing.supports_range = p.supports_range;
                                if p.content_length > 0 {
                                    existing.total_bytes = p.content_length;
                                }
                                if !p.etag.is_empty() {
                                    existing.etag = p.etag.clone();
                                }
                                if !p.last_modified.is_empty() {
                                    existing.last_modified = p.last_modified.clone();
                                }
                            }
                            existing.completed_at = None;
                            existing.sha256.clear();
                            existing.extracted_dir.clear();
                            {
                                let mut coord = self.coord.lock();
                                coord.set_downloaded_ready(replace_id, false);
                                coord.set_stop_seed(replace_id, false);
                            }

                            if let Some(new_name) = replace_name {
                                existing.category = infer_category(&new_name, "");
                                existing.filename = new_name;
                            }
                            existing.engine = "http".into();
                            existing.quality_label = "Captured".into();
                            existing.extra_headers = headers.clone();
                            existing.host_key = eff_hk.clone();
                            existing.route_id = eff_route_id.clone();
                            existing.route_label = eff_route_label.clone();
                            existing.error.clear();
                            existing.quota_reset_at = 0.0;
                            // Register `verdict_tx`, transition directly to `Downloading`, persist, and
                            // register the worker task atomically under ONE `downloads.write()` lock so
                            // the scheduler can never steal an intermediate `Queued` state.
                            if let Some(tx) = verdict_tx
                                && let Some(old_tx) =
                                    self.preintercept_txs.lock().insert(replace_id.clone(), tx)
                            {
                                let _ = old_tx.send(CapturePreInterceptVerdict::Rejected {
                                    reason: "Replaced by newer capture pre-intercept".into(),
                                });
                            }
                            existing.status = DownloadStatus::Downloading;
                            self.persist_download(existing, false);
                        }
                        let reg = self.register_worker_task(replace_id);
                        break (replace_id.clone(), old_resolved_url, reg);
                    } else {
                        let meta_dir_str = meta.save_dir.to_string_lossy().into_owned();
                        let dir_key = normalized_save_dir_key_cached(&mut dir_cache, &meta_dir_str);
                        let occupied: HashSet<String> = map
                            .values()
                            .filter(|other| {
                                normalized_save_dir_key_cached(&mut dir_cache, &other.save_dir)
                                    == dir_key
                            })
                            .map(|other| normalized_filename_key(&other.filename))
                            .collect();
                        let unique_name =
                            unique_filename_avoiding_set(&meta.save_dir, &safe_name, &occupied);
                        let mut item =
                            DownloadItem::new(meta.orig_url.clone(), unique_name, meta_dir_str);
                        item.resolved_url = resolved_url;
                        item.engine = "http".into();
                        item.quality_label = "Captured".into();
                        item.package_name = "Captured Downloads".into();
                        item.extra_headers = headers;
                        if let Some(p) = probe_hint {
                            item.supports_range = p.supports_range;
                            item.total_bytes = p.content_length;
                            item.etag = p.etag.clone();
                            item.last_modified = p.last_modified.clone();
                        }
                        item.host_key = eff_hk;
                        item.route_id = eff_route_id;
                        item.route_label = eff_route_label;
                        item.auto_extract = settings.auto_extract;
                        let id = item.id.clone();
                        // Register `verdict_tx`, publish directly as `Downloading`, and register the
                        // worker task atomically under ONE `downloads.write()` lock.
                        if let Some(tx) = verdict_tx {
                            self.preintercept_txs.lock().insert(id.clone(), tx);
                        }
                        self.coord.lock().set_stop_seed(&id, false);
                        item.status = DownloadStatus::Downloading;
                        self.persist_download(&item, true);
                        map.insert(id.clone(), item);
                        let reg = self.register_worker_task(&id);
                        break (id, String::new(), reg);
                    }
                }
            };
            park_attempts = park_attempts.saturating_add(1);
            if !parked_torrent_gid.is_empty() {
                let _ = self.torrents.remove(&parked_torrent_gid, false).await;
            }
        };

        if !old_resolved_url.is_empty() {
            self.cleanup_orphan_torrent_file(&old_resolved_url);
        }

        if let Some(ref gid) = meta.grabbed_id {
            self.grabber_remove_item(gid);
        }

        self.sync_sleep_inhibitor(1);
        self.emit_downloads_updated(true);
        let eng = Arc::clone(self);
        let worker_id = dl_id.clone();
        rt.spawn(async move {
            eng.run_download_worker(worker_id, reg).await;
        });
        Some(dl_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_browser_stream_started(
        &self,
        meta: &CaptureSessionMeta,
        guid: String,
        url: String,
        filename: String,
        total_bytes: u64,
        headers: HashMap<String, String>,
        host_key: String,
        route_id: String,
    ) {
        let settings = self.settings.read().clone();
        let safe_name = sanitize_filename(if filename.trim().is_empty() {
            "download"
        } else {
            filename.trim()
        });
        let eff_hk = if !host_key.is_empty() {
            host_key
        } else {
            host_key_from_url(&meta.orig_url)
        };
        let eff_route = if route_id.is_empty() {
            meta.route_id.clone()
        } else {
            route_id
        };

        let meta_dir_str = meta.save_dir.to_string_lossy().into_owned();
        let mut dir_cache: HashMap<String, String> = {
            let mut distinct: HashSet<String> = {
                let map = self.downloads.read();
                map.values().map(|d| d.save_dir.clone()).collect()
            };
            distinct.insert(meta_dir_str.clone());
            let mut c = HashMap::with_capacity(distinct.len());
            for sd in distinct {
                c.insert(sd.clone(), normalized_save_dir_key(Path::new(&sd)));
            }
            c
        };

        let mut old_resolved_url = String::new();
        let mut stale_torrent_gid = String::new();
        {
            let mut map = self.downloads.write();
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }
            let dir_key = normalized_save_dir_key_cached(&mut dir_cache, &meta_dir_str);
            let replace_target_id = meta.replace_download_id.as_ref().and_then(|rid| {
                let can_replace = map.get(rid).is_some_and(|ex| {
                    !matches!(
                        ex.status,
                        DownloadStatus::Completed
                            | DownloadStatus::Extracting
                            | DownloadStatus::Downloading
                            | DownloadStatus::Seeding
                    )
                }) && !self.coord.lock().has_live_active_task(rid);
                can_replace.then(|| rid.clone())
            });

            if let Some(ref rid) = replace_target_id {
                let other_owns_old_path = map.get(rid).is_some_and(|existing_ref| {
                    let old_dir_key =
                        normalized_save_dir_key_cached(&mut dir_cache, &existing_ref.save_dir);
                    let old_name_key = normalized_filename_key(&existing_ref.filename);
                    map.values().any(|other| {
                        other.id != *rid
                            && normalized_save_dir_key_cached(&mut dir_cache, &other.save_dir)
                                == old_dir_key
                            && normalized_filename_key(&other.filename) == old_name_key
                    })
                });
                if !other_owns_old_path && let Some(existing_ref) = map.get(rid) {
                    let save_root = PathBuf::from(&existing_ref.save_dir);
                    let old_target = save_root.join(sanitize_filename(&existing_ref.filename));
                    let old_part = part_path(&old_target);
                    if let Ok(canon_root) = fs::canonicalize(win_long_fs_path(&save_root)) {
                        safe_delete_contained_path(&old_part, &canon_root, false);
                    }
                }
            }

            let occupied: HashSet<String> = map
                .values()
                .filter(|other| {
                    replace_target_id.as_deref() != Some(other.id.as_str())
                        && normalized_save_dir_key_cached(&mut dir_cache, &other.save_dir)
                            == dir_key
                })
                .map(|other| normalized_filename_key(&other.filename))
                .collect();
            let unique_name = unique_filename_avoiding_set(&meta.save_dir, &safe_name, &occupied);

            let dl_id = if let Some(rid) = replace_target_id {
                let old_item = map.get_mut(&rid).expect("replace_target_id checked above");
                if !old_item.torrent_gid.is_empty() {
                    stale_torrent_gid = std::mem::take(&mut old_item.torrent_gid);
                    self.coord
                        .lock()
                        .torrent_gid_engines
                        .remove(&stale_torrent_gid);
                }
                old_resolved_url = std::mem::replace(&mut old_item.resolved_url, url);
                old_item.filename = unique_name.clone();
                old_item.category = infer_category(&unique_name, "");
                old_item.save_dir = meta_dir_str;
                old_item.engine = "webkit".into();
                old_item.quality_label = "Browser Stream".into();
                if old_item.package_name.trim().is_empty() {
                    old_item.package_name = "Browser Downloads".into();
                }
                old_item.total_bytes = total_bytes;
                old_item.downloaded_bytes = 0;
                old_item.speed_bps = 0.0;
                old_item.upload_bps = 0.0;
                old_item.eta_seconds = 0;
                old_item.uploaded_bytes = 0;
                old_item.seeding_elapsed_secs = 0.0;
                old_item.share_ratio = 0.0;
                old_item.seeders = 0;
                old_item.peers = 0;
                old_item.is_live = false;
                old_item.live_from_start = false;
                old_item.bitrate_kbps = 0;
                old_item.password_protected = false;
                old_item.format_id = "best".into();
                old_item.container = "auto".into();
                old_item.codec = "auto".into();
                old_item.ydl_format_spec.clear();
                old_item.chunks.clear();
                old_item.etag.clear();
                old_item.last_modified.clear();
                old_item.supports_range = false;
                old_item.completed_at = None;
                old_item.sha256.clear();
                old_item.extracted_dir.clear();
                old_item.error.clear();
                old_item.quota_reset_at = 0.0;
                old_item.status = DownloadStatus::Downloading;
                old_item.auto_extract = settings.auto_extract;
                old_item.extra_headers = headers;
                old_item.host_key = eff_hk;
                old_item.route_id = eff_route.clone();
                old_item.route_label = clean_route_label(&eff_route, &meta.route_label);
                self.coord.lock().clear_item_password(&rid);
                self.persist_download(old_item, false);
                rid
            } else {
                let mut item = DownloadItem::new(
                    if meta.orig_url.is_empty() {
                        url.clone()
                    } else {
                        meta.orig_url.clone()
                    },
                    unique_name,
                    meta_dir_str,
                );
                item.resolved_url = url;
                item.engine = "webkit".into();
                item.quality_label = "Browser Stream".into();
                item.package_name = "Browser Downloads".into();
                item.total_bytes = total_bytes;
                item.status = DownloadStatus::Downloading;
                item.auto_extract = settings.auto_extract;
                item.extra_headers = headers;
                item.host_key = eff_hk;
                item.route_id = eff_route.clone();
                item.route_label = clean_route_label(&eff_route, &meta.route_label);

                let dl_id = item.id.clone();
                self.persist_download(&item, true);
                map.insert(dl_id.clone(), item);
                dl_id
            };
            let run_id = self.next_run_id.fetch_add(1, Ordering::SeqCst);
            let mut coord = self.coord.lock();
            coord.set_downloaded_ready(&dl_id, false);
            coord.set_stop_seed(&dl_id, false);
            coord.bind_browser_stream(guid, dl_id.clone());
            // Register cooperative pause/cancel tokens atomically so Pause and Remove work on webkit streams
            let _ = coord.register_browser_stream_tokens(&dl_id, run_id);
        }

        if !stale_torrent_gid.is_empty()
            && let Some(rt) = self.runtime_handle()
        {
            let torrents = Arc::clone(&self.torrents);
            rt.spawn(async move {
                let _ = torrents.remove(&stale_torrent_gid, false).await;
            });
        }
        if !old_resolved_url.is_empty() {
            self.cleanup_orphan_torrent_file(&old_resolved_url);
        }

        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        self.sync_sleep_inhibitor(1);
        if let Some(ref gid) = meta.grabbed_id {
            self.grabber_remove_item(gid);
        }
        self.emit_downloads_updated(true);
    }

    fn handle_browser_stream_progress(
        &self,
        guid: &str,
        received_bytes: u64,
        total_bytes: u64,
        speed_bps: f64,
    ) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let dl_id = {
            let coord = self.coord.lock();
            let Some(dl_id) = coord.browser_stream_download_id(guid) else {
                return;
            };
            if coord.is_worker_cancelled_or_paused(&dl_id) {
                return;
            }
            dl_id
        };
        let updated = {
            let mut map = self.downloads.write();
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }
            if let Some(it) = map.get_mut(&dl_id)
                && it.status == DownloadStatus::Downloading
            {
                let mut coord = self.coord.lock();
                if coord.browser_stream_download_id(guid).as_deref() != Some(dl_id.as_str())
                    || coord.is_worker_cancelled_or_paused(&dl_id)
                {
                    false
                } else {
                    coord.touch_progress(&dl_id, Instant::now());
                    drop(coord);
                    it.downloaded_bytes = received_bytes;
                    if total_bytes > 0 {
                        it.total_bytes = total_bytes.max(received_bytes);
                    }
                    it.speed_bps = speed_bps.max(0.0);
                    it.eta_seconds = if it.total_bytes > received_bytes && speed_bps > 1.0 {
                        ((it.total_bytes - received_bytes) as f64 / speed_bps) as u64
                    } else {
                        0
                    };
                    true
                }
            } else {
                false
            }
        };
        if updated && !self.shutting_down.load(Ordering::Acquire) {
            self.emit_downloads_updated(false);
        }
    }

    /// Synchronously claim a finishing browser stream under strict `downloads -> browser_stream_ids`
    /// lock ordering, verify active state, and register a tracked `ActiveTaskGuard` before spawning
    /// post-capture file move and extraction off the capture event bridge loop.
    pub(crate) fn claim_browser_stream_finish(
        self: &Arc<Self>,
        guid: &str,
        staging_path: PathBuf,
        filename: String,
        total_bytes: u64,
    ) -> Option<ClaimedBrowserStreamFinish> {
        let unlink_staging = || {
            if fs::symlink_metadata(win_long_fs_path(&staging_path)).is_ok() {
                let _ = safe_unlink(&staging_path);
            }
        };

        // Acquire `downloads.write()` BEFORE locking `coord` (matching global `downloads -> coord`
        // lock ordering used across manager & capture_bridge) so claiming the stream, checking
        // state, pausing on shutdown, and registering the worker barrier are atomic.
        let claimed = {
            let mut map = self.downloads.write();
            let (dl_id, cancelled, paused, cur_run_if_no_task) = {
                let mut coord = self.coord.lock();
                let Some(dl_id) = coord.unbind_browser_stream_by_guid(guid) else {
                    drop(coord);
                    drop(map);
                    unlink_staging();
                    return None;
                };
                let cancelled = coord.is_worker_cancelled(&dl_id);
                let paused = coord.is_worker_paused(&dl_id);
                let cur_run_if_no_task = if !coord.has_live_active_task(&dl_id) {
                    coord.current_worker_run_id(&dl_id)
                } else {
                    None
                };
                (dl_id, cancelled, paused, cur_run_if_no_task)
            };
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            let Some(it) = map.get_mut(&dl_id) else {
                let cur_run = self.coord.lock().current_worker_run_id(&dl_id);
                drop(map);
                if let Some(rid) = cur_run {
                    self.cleanup_worker_tokens(&dl_id, rid);
                }
                unlink_staging();
                return None;
            };
            if cancelled || paused || shutting_down || it.status != DownloadStatus::Downloading {
                if shutting_down && it.status == DownloadStatus::Downloading {
                    it.status = DownloadStatus::Paused;
                    it.speed_bps = 0.0;
                    it.eta_seconds = 0;
                    it.error = "Browser capture interrupted by shutdown.".into();
                    self.persist_download(it, false);
                }
                drop(map);
                if let Some(rid) = cur_run_if_no_task {
                    self.cleanup_worker_tokens(&dl_id, rid);
                }
                unlink_staging();
                return None;
            }
            let sd = PathBuf::from(&it.save_dir);
            let dn = if filename.trim().is_empty() {
                it.filename.clone()
            } else {
                sanitize_filename(&filename)
            };
            // Safe under `downloads.write()`: `register_worker_task` never acquires `downloads`
            // or `browser_stream_ids` (matching `schedule_queued_downloads` & `force_start_download`).
            let reg = self.register_worker_task(&dl_id);
            let run_id = reg.run_id;
            let cancel_tok = Arc::clone(&reg.cancel_token);
            let prior_exits = reg.prior_exits;
            let task_guard =
                ActiveTaskGuard::worker(Arc::clone(self), dl_id.clone(), run_id, reg.exit_guard);
            ClaimedBrowserStreamFinish {
                dl_id,
                save_dir: sd,
                desired_name: dn,
                staging_path,
                total_bytes,
                run_id,
                cancel_tok,
                prior_exits,
                task_guard,
            }
        };

        Some(claimed)
    }

    pub async fn handle_browser_stream_finished(
        self: &Arc<Self>,
        guid: &str,
        staging_path: PathBuf,
        filename: String,
        total_bytes: u64,
    ) {
        if let Some(claimed) =
            self.claim_browser_stream_finish(guid, staging_path, filename, total_bytes)
        {
            self.finish_claimed_browser_stream(claimed).await;
        }
    }

    pub(crate) async fn finish_claimed_browser_stream(
        self: &Arc<Self>,
        claimed: ClaimedBrowserStreamFinish,
    ) {
        let ClaimedBrowserStreamFinish {
            dl_id,
            save_dir,
            desired_name,
            staging_path,
            total_bytes,
            run_id,
            cancel_tok,
            prior_exits,
            mut task_guard,
        } = claimed;

        self.finish_claimed_browser_stream_inner(
            dl_id,
            save_dir,
            desired_name,
            staging_path,
            total_bytes,
            run_id,
            cancel_tok,
            prior_exits,
        )
        .await;

        // Mark normal completion BEFORE dropping guard so Drop only treats panics/aborts as abnormal.
        task_guard.mark_finished();
        // Release worker maps & exit barrier BEFORE refreshing sleep inhibitor / notifying scheduler.
        drop(task_guard);
        self.refresh_sleep_inhibitor();
        self.scheduler_notify.notify_one();
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_claimed_browser_stream_inner(
        self: &Arc<Self>,
        dl_id: String,
        save_dir: PathBuf,
        desired_name: String,
        staging_path: PathBuf,
        total_bytes: u64,
        run_id: u64,
        cancel_tok: CancelToken,
        prior_exits: Vec<ExitSignal>,
    ) {
        let unlink_staging = || {
            if fs::symlink_metadata(win_long_fs_path(&staging_path)).is_ok() {
                let _ = safe_unlink(&staging_path);
            }
        };

        for prev in prior_exits {
            prev.wait().await;
        }
        // Load `cancel_tok` strictly BEFORE `shutting_down` so `shutdown()`'s
        // `shutting_down=true -> cancel_tok=true` ordering never misclassifies shutdown as cancel.
        let cancelled = cancel_tok.load(Ordering::Acquire);
        let shutting_down = self.shutting_down.load(Ordering::Acquire);
        let is_current = self.is_current_worker(&dl_id, run_id);
        let can_commit_superseded_webkit = !cancelled && !shutting_down && !is_current && {
            let map = self.downloads.read();
            self.coord.lock().has_worker(&dl_id)
                && map.get(&dl_id).is_some_and(|it| {
                    it.completed_at.is_none()
                        && it.engine.eq_ignore_ascii_case("webkit")
                        && !matches!(
                            it.status,
                            DownloadStatus::Completed | DownloadStatus::Extracting
                        )
                })
        };
        if cancelled || shutting_down || (!is_current && !can_commit_superseded_webkit) {
            unlink_staging();
            if shutting_down {
                self.pause_browser_stream_on_shutdown_if_current(&dl_id, run_id);
            }
            return;
        }

        let _ = fs::create_dir_all(win_long_fs_path(&save_dir));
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
        let dir_key = normalized_save_dir_key(&save_dir);

        // Atomically re-verify ownership and reserve `final_name` inside `downloads.write()`
        // BEFORE spawning the blocking move so two concurrent browser streams finishing in
        // the same directory can never claim the same target filename.
        let reserved: Option<(String, String)> = {
            let mut map = self.downloads.write();
            let cancelled_now = cancel_tok.load(Ordering::Acquire);
            let shutting_down_now = self.shutting_down.load(Ordering::Acquire);
            let is_current_now = self.is_current_worker(&dl_id, run_id);
            let can_commit_now = !cancelled_now
                && !shutting_down_now
                && (is_current_now
                    || (self.coord.lock().has_worker(&dl_id)
                        && map.get(&dl_id).is_some_and(|it| {
                            it.completed_at.is_none()
                                && it.engine.eq_ignore_ascii_case("webkit")
                                && !matches!(
                                    it.status,
                                    DownloadStatus::Completed | DownloadStatus::Extracting
                                )
                        })));
            if !can_commit_now {
                None
            } else {
                let occupied: HashSet<String> = map
                    .values()
                    .filter(|other| {
                        other.id != dl_id
                            && normalized_save_dir_key_cached(&mut dir_cache, &other.save_dir)
                                == dir_key
                    })
                    .map(|other| normalized_filename_key(&other.filename))
                    .collect();
                let final_name = unique_filename_avoiding_set(&save_dir, &desired_name, &occupied);
                let prev_filename = map
                    .get_mut(&dl_id)
                    .map(|it| std::mem::replace(&mut it.filename, final_name.clone()))
                    .unwrap_or_default();
                Some((final_name, prev_filename))
            }
        };
        let Some((final_name, prev_filename)) = reserved else {
            unlink_staging();
            if self.shutting_down.load(Ordering::Acquire) {
                self.pause_browser_stream_on_shutdown_if_current(&dl_id, run_id);
            }
            return;
        };
        let final_dest = save_dir.join(&final_name);

        let src_move = staging_path.clone();
        let dst_move = final_dest.clone();
        let moved = tokio::task::spawn_blocking(move || {
            if let Err(_rename_err) = safe_replace(&src_move, &dst_move) {
                match fs::copy(win_long_fs_path(&src_move), win_long_fs_path(&dst_move)) {
                    Ok(_) => {
                        // Do NOT unlink `src_move` here; `finish_claimed_browser_stream_inner`
                        // unlinks `staging_path` only AFTER `finalize_moved_browser_stream` commits.
                    }
                    Err(e) => {
                        let _ = safe_unlink(&dst_move);
                        return Err(e);
                    }
                }
            }
            let sz = fs::metadata(win_long_fs_path(&dst_move))
                .map(|m| m.len())
                .unwrap_or(total_bytes);
            Ok::<u64, std::io::Error>(sz)
        })
        .await
        .map_err(|e| std::io::Error::other(format!("Move task panicked: {e}")))
        .and_then(|r| r);

        let final_sz = match moved {
            Ok(sz) => sz,
            Err(e) => {
                if !prev_filename.is_empty() {
                    let save_dir_key = normalized_save_dir_key(&save_dir);
                    let prev_name_key = normalized_filename_key(&prev_filename);
                    let mut map = self.downloads.write();
                    let mut dir_cache = HashMap::new();
                    let sibling_owns_prev = map.iter().any(|(oid, o)| {
                        oid != &dl_id
                            && normalized_save_dir_key_cached(&mut dir_cache, &o.save_dir)
                                == save_dir_key
                            && normalized_filename_key(&o.filename) == prev_name_key
                    });
                    if !sibling_owns_prev
                        && let Some(it) = map.get_mut(&dl_id)
                        && it.filename == final_name
                        && !matches!(
                            it.status,
                            DownloadStatus::Completed | DownloadStatus::Extracting
                        )
                    {
                        it.filename = prev_filename;
                    }
                }
                unlink_staging();
                // Load `cancel_tok` strictly BEFORE `shutting_down` so shutdown never marks
                // the item `Failed` or leaves it stuck in `Downloading`.
                let cancelled = cancel_tok.load(Ordering::Acquire);
                let shutting_down = self.shutting_down.load(Ordering::Acquire);
                if shutting_down {
                    self.pause_browser_stream_on_shutdown_if_current(&dl_id, run_id);
                } else if !cancelled && self.is_current_worker(&dl_id, run_id) {
                    self.handle_browser_stream_failed_by_id(
                        &dl_id,
                        &format!("Failed to move browser download to save folder: {e}"),
                    );
                }
                return;
            }
        };

        let proceed_extract = self.finalize_moved_browser_stream_with_rollback(
            &dl_id,
            run_id,
            &cancel_tok,
            &save_dir,
            &final_name,
            &final_dest,
            final_sz,
            (!prev_filename.is_empty()).then_some(prev_filename.as_str()),
        );
        // Only unlink `staging_path` (if copy fallback left it behind) AFTER commit/abort.
        unlink_staging();
        if !proceed_extract {
            // For non-auto-extract archives already atomically committed as `Completed`, run a
            // read-only encryption probe outside locks without ever mutating `status`.
            self.probe_completed_archive_encryption(&dl_id, &final_dest, &cancel_tok)
                .await;
            return;
        }

        let mut extract_outcome = match self
            .maybe_extract_completed(&dl_id, run_id, &final_dest, &cancel_tok)
            .await
        {
            Ok(res) => res,
            Err(NetError::Cancelled) => {
                debug!(id = %dl_id, "Browser-stream post-capture extraction cancelled");
                return;
            }
            Err(NetError::Paused) => {
                // On shutdown, `maybe_extract_completed` intentionally leaves status='extracting'
                // in SQLite for startup recovery; otherwise mark Paused cleanly.
                if !self.shutting_down.load(Ordering::Acquire) {
                    self.mark_item_paused_if_current(&dl_id, run_id);
                }
                return;
            }
            Err(other) => {
                let mut outcome = ExtractOutcome::empty(Arc::clone(&self.coord));
                outcome.warning = format!(
                    "Download saved, but extraction failed: {}",
                    self.redact_error(&other.to_string(), None)
                        .chars()
                        .take(220)
                        .collect::<String>()
                );
                outcome
            }
        };

        let mut re_ran_extract = false;
        let completed = loop {
            match self.finalize_post_extract_step(&dl_id, run_id, &cancel_tok, &mut extract_outcome)
            {
                PostExtractDecision::Completed(_) => break true,
                PostExtractDecision::DoneSilent | PostExtractDecision::Cancelled => return,
                PostExtractDecision::RunExtract => {
                    if !re_ran_extract {
                        re_ran_extract = true;
                        extract_outcome = match self
                            .maybe_extract_completed(&dl_id, run_id, &final_dest, &cancel_tok)
                            .await
                        {
                            Ok(res) => res,
                            Err(NetError::Cancelled) => {
                                debug!(
                                    id = %dl_id,
                                    "Browser-stream post-capture re-extraction cancelled"
                                );
                                return;
                            }
                            Err(NetError::Paused) => {
                                if !self.shutting_down.load(Ordering::Acquire) {
                                    self.mark_item_paused_if_current(&dl_id, run_id);
                                }
                                return;
                            }
                            Err(other) => {
                                let mut outcome = ExtractOutcome::empty(Arc::clone(&self.coord));
                                outcome.warning = format!(
                                    "Download saved, but extraction failed: {}",
                                    self.redact_error(&other.to_string(), None)
                                        .chars()
                                        .take(220)
                                        .collect::<String>()
                                );
                                outcome
                            }
                        };
                    } else {
                        extract_outcome.skipped_disabled = false;
                    }
                    continue;
                }
                PostExtractDecision::RetryPassword => {}
            }

            match self
                .retry_auto_extract_remaining(&dl_id, run_id, &mut extract_outcome, &cancel_tok)
                .await
            {
                Ok(()) => {}
                Err(NetError::Cancelled) => {
                    debug!(
                        id = %dl_id,
                        "Browser-stream post-capture password retry extraction cancelled"
                    );
                    return;
                }
                Err(NetError::Paused) => {
                    if !self.shutting_down.load(Ordering::Acquire) {
                        self.mark_item_paused_if_current(&dl_id, run_id);
                    }
                    return;
                }
                Err(other) => {
                    extract_outcome.password_failed = false;
                    extract_outcome.warning = format!(
                        "Download saved, but extraction failed: {}",
                        self.redact_error(&other.to_string(), None)
                            .chars()
                            .take(220)
                            .collect::<String>()
                    );
                }
            }
        };

        if completed {
            self.emit_downloads_updated(true);
            self.emit_notification("Download Complete", final_name);
            if let Some(fname) = extract_outcome.password_prompt_filename {
                self.emit(EngineEvent::ArchivePasswordDetected {
                    download_id: dl_id,
                    filename: fname,
                    is_completed: true,
                });
            }
        }
    }

    /// Atomically commit or clean up a browser-stream file that has already been moved from
    /// staging to `final_dest`. Returns `true` when the caller should proceed to
    /// `maybe_extract_completed`, or `false` when the stream has finished or aborted.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finalize_moved_browser_stream(
        &self,
        dl_id: &str,
        run_id: u64,
        cancel_tok: &CancelToken,
        save_dir: &Path,
        final_name: &str,
        final_dest: &Path,
        final_sz: u64,
    ) -> bool {
        self.finalize_moved_browser_stream_with_rollback(
            dl_id, run_id, cancel_tok, save_dir, final_name, final_dest, final_sz, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_moved_browser_stream_with_rollback(
        &self,
        dl_id: &str,
        run_id: u64,
        cancel_tok: &CancelToken,
        save_dir: &Path,
        final_name: &str,
        final_dest: &Path,
        final_sz: u64,
        prev_filename: Option<&str>,
    ) -> bool {
        let (abort_unlink, completed_record_bytes, notify_completed, emit_updated, cleanup_run_id): (
            Option<bool>,
            Option<u64>,
            bool,
            bool,
            Option<u64>,
        ) = {
            let mut map = self.downloads.write();
            // Load `cancel_tok` BEFORE `shutting_down` so `shutdown()`'s
            // `shutting_down=true -> cancel_tok=true` ordering never misclassifies shutdown as cancel.
            let cancelled = cancel_tok.load(Ordering::Acquire);
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            let is_current = self.is_current_worker(dl_id, run_id);

            if shutting_down
                && let Some(it) = map.get_mut(dl_id)
                && (is_current
                    || (self.coord.lock().has_worker(dl_id)
                        && it.completed_at.is_none()
                        && it.engine.eq_ignore_ascii_case("webkit")
                        && !matches!(
                            it.status,
                            DownloadStatus::Completed | DownloadStatus::Extracting
                        )))
            {
                // Graceful shutdown after moving the finished file to `final_dest`
                // (including after Pause -> Resume bumped `worker_run_ids` while moving):
                // preserve the file on disk and persist final state to SQLite.
                let was_never_completed = it.completed_at.is_none();
                it.filename = final_name.to_string();
                it.total_bytes = final_sz.max(it.total_bytes);
                it.downloaded_bytes = final_sz;
                it.strip_sensitive_headers();
                it.speed_bps = 0.0;
                it.eta_seconds = 0;
                it.sha256.clear();
                it.error.clear();
                let record_bytes = if it.auto_extract && is_extractable_archive_name(final_name) {
                    it.status = DownloadStatus::Extracting;
                    None
                } else {
                    it.completed_at = Some(unix_now_f64());
                    it.status = DownloadStatus::Completed;
                    was_never_completed.then(|| it.total_bytes.max(it.downloaded_bytes))
                };
                self.persist_download(it, false);
                (Some(false), record_bytes, false, false, None)
            } else if !shutting_down
                && !cancelled
                && let Some(it) = map.get_mut(dl_id)
                && it.completed_at.is_none()
                && !matches!(
                    it.status,
                    DownloadStatus::Completed | DownloadStatus::Extracting
                )
                && (is_current
                    || (self.coord.lock().has_worker(dl_id)
                        && it.engine.eq_ignore_ascii_case("webkit")))
            {
                // Atomically commit `final_dest` / `final_sz` and transition out of
                // `Downloading`/`Paused` BEFORE releasing `downloads.write()` (both for the
                // current worker and when Pause -> Resume bumped `worker_run_ids` while the
                // finished browser-stream file was moving). This guarantees no concurrent
                // Pause -> Resume can supersede completion, strip headers under a successor
                // worker, or overwrite `final_dest`.
                it.filename = final_name.to_string();
                it.total_bytes = final_sz.max(it.total_bytes);
                it.downloaded_bytes = final_sz;
                it.strip_sensitive_headers();
                it.speed_bps = 0.0;
                it.eta_seconds = 0;
                it.sha256.clear();
                it.error.clear();
                if it.auto_extract && is_extractable_archive_name(final_name) {
                    it.status = DownloadStatus::Extracting;
                    self.persist_download(it, false);
                    if !is_current {
                        // Reclaim worker ownership atomically so this finishing worker completes
                        // post-capture extraction cleanly while any queued successor exits as a no-op.
                        self.coord.lock().reclaim_worker_for_extract(
                            dl_id,
                            run_id,
                            Arc::clone(cancel_tok),
                            None,
                        );
                    }
                    (None, None, false, true, None)
                } else {
                    it.completed_at = Some(unix_now_f64());
                    it.status = DownloadStatus::Completed;
                    let record_bytes = Some(it.total_bytes.max(it.downloaded_bytes));
                    let cleanup_rid = {
                        let mut coord = self.coord.lock();
                        coord.set_downloaded_ready(dl_id, true);
                        coord.current_worker_run_id(dl_id)
                    };
                    self.persist_download(it, false);
                    (Some(false), record_bytes, true, true, cleanup_rid)
                }
            } else {
                // Removed, non-shutdown cancel/redownload, or superseded by a different transfer:
                // unlink `final_dest` only if no other live item (and not a Completed/Extracting
                // `dl_id`) owns `(save_dir, final_name)`.
                let save_dir_key = normalized_save_dir_key(save_dir);
                let final_name_key = normalized_filename_key(final_name);
                let mut dir_cache = HashMap::new();
                let other_owns_final = map.iter().any(|(oid, o)| {
                    normalized_save_dir_key_cached(&mut dir_cache, &o.save_dir) == save_dir_key
                        && normalized_filename_key(&o.filename) == final_name_key
                        && (oid != dl_id
                            || matches!(
                                o.status,
                                DownloadStatus::Completed | DownloadStatus::Extracting
                            ))
                });
                if let Some(prev_name) = prev_filename
                    && !prev_name.is_empty()
                {
                    let prev_name_key = normalized_filename_key(prev_name);
                    let sibling_owns_prev = map.iter().any(|(oid, o)| {
                        oid != dl_id
                            && normalized_save_dir_key_cached(&mut dir_cache, &o.save_dir)
                                == save_dir_key
                            && normalized_filename_key(&o.filename) == prev_name_key
                    });
                    if !sibling_owns_prev
                        && let Some(it) = map.get_mut(dl_id)
                        && it.filename == final_name
                        && !matches!(
                            it.status,
                            DownloadStatus::Completed | DownloadStatus::Extracting
                        )
                    {
                        it.filename = prev_name.to_string();
                    }
                }
                (Some(!other_owns_final), None, false, false, None)
            }
        };

        if let Some(rid) = cleanup_run_id {
            self.cleanup_worker_tokens(dl_id, rid);
        }
        if let Some(bytes) = completed_record_bytes {
            self.record_completed_transfer_stats(bytes);
        }
        if emit_updated {
            self.emit_downloads_updated(true);
        }
        if notify_completed {
            self.emit_notification("Download Complete", final_name.to_string());
        }
        if let Some(should_unlink) = abort_unlink {
            if should_unlink && fs::symlink_metadata(win_long_fs_path(final_dest)).is_ok() {
                let _ = safe_unlink(final_dest);
            }
            return false;
        }
        true
    }

    /// Silently transition a still-`Downloading` browser-stream item to `Paused` in memory and
    /// SQLite during graceful shutdown (without emitting UI updates) if this worker is still current.
    fn pause_browser_stream_on_shutdown_if_current(&self, dl_id: &str, run_id: u64) {
        let mut map = self.downloads.write();
        if self.is_current_worker(dl_id, run_id)
            && let Some(it) = map.get_mut(dl_id)
            && it.status == DownloadStatus::Downloading
        {
            it.status = DownloadStatus::Paused;
            it.speed_bps = 0.0;
            it.eta_seconds = 0;
            it.error = "Browser capture interrupted by shutdown.".into();
            self.persist_download(it, false);
        }
    }

    fn handle_browser_stream_failed(&self, guid: &str, error: &str) {
        let clean = self.redact_error(error, None);
        let (dl_id, cur_run, updated, shutting_down, failed_name, err_body) = {
            let mut map = self.downloads.write();
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            let Some(dl_id) = self.coord.lock().unbind_browser_stream_by_guid(guid) else {
                return;
            };
            let (cur_run, updated, fname, err_body) = if let Some(it) = map.get_mut(&dl_id) {
                if it.status == DownloadStatus::Downloading {
                    let rid = self.coord.lock().current_worker_run_id(&dl_id);
                    it.status = if shutting_down {
                        DownloadStatus::Paused
                    } else {
                        DownloadStatus::Failed
                    };
                    it.speed_bps = 0.0;
                    it.eta_seconds = 0;
                    let err_copy = clean.clone();
                    it.error = if shutting_down {
                        "Browser capture interrupted by shutdown.".into()
                    } else {
                        clean
                    };
                    let fname = it.filename.clone();
                    self.persist_download(it, false);
                    (rid, true, fname, err_copy)
                } else {
                    (None, false, String::new(), String::new())
                }
            } else {
                let rid = self.coord.lock().current_worker_run_id(&dl_id);
                (rid, false, String::new(), String::new())
            };
            (dl_id, cur_run, updated, shutting_down, fname, err_body)
        };
        if let Some(rid) = cur_run {
            self.cleanup_worker_tokens(&dl_id, rid);
        }
        if updated && !shutting_down {
            self.emit_downloads_updated(true);
            let body = if err_body.is_empty() {
                failed_name
            } else {
                format!("{failed_name}: {err_body}")
            };
            self.emit_notification("Download Failed", body);
        }
    }

    fn handle_browser_stream_failed_by_id(&self, dl_id: &str, error: &str) {
        let clean = self.redact_error(error, None);
        let (updated, shutting_down, failed_name, err_body) = {
            let mut map = self.downloads.write();
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if let Some(it) = map.get_mut(dl_id)
                && it.status == DownloadStatus::Downloading
            {
                it.status = if shutting_down {
                    DownloadStatus::Paused
                } else {
                    DownloadStatus::Failed
                };
                it.speed_bps = 0.0;
                it.eta_seconds = 0;
                let err_copy = clean.clone();
                it.error = if shutting_down {
                    "Browser capture interrupted by shutdown.".into()
                } else {
                    clean
                };
                let fname = it.filename.clone();
                self.persist_download(it, false);
                (true, shutting_down, fname, err_copy)
            } else {
                (false, shutting_down, String::new(), String::new())
            }
        };
        if updated && !shutting_down {
            self.emit_downloads_updated(true);
            let body = if err_body.is_empty() {
                failed_name
            } else {
                format!("{failed_name}: {err_body}")
            };
            self.emit_notification("Download Failed", body);
        }
    }

    async fn handle_capture_cooldown(
        self: &Arc<Self>,
        meta: &CaptureSessionMeta,
        orig_url: &str,
        host_key: &str,
        wait_seconds: u64,
        message: &str,
    ) {
        let eff_url = if orig_url.trim().is_empty() {
            meta.orig_url.as_str()
        } else {
            orig_url.trim()
        };
        let eff_hk = {
            let derived = host_key_from_url(eff_url);
            if !derived.is_empty() {
                derived
            } else {
                host_key.trim().to_ascii_lowercase()
            }
        };
        let clean_msg = self.redact_error(message, None);
        let route_id = if meta.route_id.is_empty() {
            "direct".to_string()
        } else {
            meta.route_id.clone()
        };

        let rot_key = meta
            .grabbed_id
            .as_deref()
            .or(meta.replace_download_id.as_deref())
            .unwrap_or(eff_url)
            .to_string();

        // Dedup repeated cooldown reports on the same route
        {
            let mut cooled = self.capture_cooled_routes.lock();
            let entry = cooled.entry(rot_key.clone()).or_default();
            if !entry.insert(route_id.clone()) {
                return;
            }
        }

        if !eff_hk.is_empty() {
            self.quotas.set_cooldown(
                &eff_hk,
                wait_seconds.max(5) as f64,
                &clean_msg,
                true,
                &route_id,
            );
        }
        self.emit_downloads_updated(true);

        // Attempt automatic proxy rotation up to 3 hops if proxy pool is active
        let (tried, rot_count) = {
            let mut rot = self.capture_rot_state.lock();
            let entry = rot
                .entry(rot_key.clone())
                .or_insert_with(|| (HashSet::new(), 0));
            entry.0.insert(route_id.clone());
            (entry.0.clone(), entry.1)
        };

        let settings = self.settings.read().clone();
        let mut capture_excluded = tried.clone();
        // Exclude dual-stack local_address routes for Chromium (matching `select_capture_route`)
        for ds in ["direct_ipv4", "direct_ipv6"] {
            capture_excluded.insert(ds.into());
        }
        if rot_count < MAX_CAPTURE_PROXY_ROTATIONS
            && settings.proxy_mode != "off"
            && (settings.proxy_capture_affinity || settings.proxy_mode == "always_proxy")
            && self.has_alternate_route(&settings, &eff_hk, eff_url, "", &capture_excluded)
        {
            {
                let mut rot = self.capture_rot_state.lock();
                if let Some(entry) = rot.get_mut(&rot_key) {
                    entry.1 = entry.1.saturating_add(1);
                }
            }
            self.emit_toast(
                "info",
                "Rotating Capture Proxy",
                format!("Cooldown detected on {eff_hk}; switching to an alternate proxy route..."),
                false,
                "",
            );
            let _ = self
                .open_capture_internal(
                    eff_url,
                    meta.replace_download_id.as_deref(),
                    meta.grabbed_id.as_deref(),
                    Some(tried),
                    false,
                    Some(meta.unwrap_mode),
                    Some(meta.skip_preintercept),
                )
                .await;
            return;
        }

        self.emit_toast("warning", "Host Cooldown Active", clean_msg, false, "");
    }

    /// Reveal a hidden/headless capture browser window (e.g. when user clicks "Show Browser").
    pub async fn capture_reveal_browser(&self) -> bool {
        self.capture.reveal_window().await
    }

    /// Cancel any active capture session and reset the capture UI pill to idle.
    pub async fn capture_cancel(&self) -> u64 {
        *self.capture_meta.lock() = None;
        let seq = self.capture.cancel().await;
        let shutting_down = self.shutting_down.load(Ordering::Acquire);
        self.drain_abandoned_browser_streams(
            if shutting_down {
                "Browser capture interrupted by shutdown."
            } else {
                "Browser capture session was cancelled before download completed."
            },
            shutting_down,
        );
        if !shutting_down {
            self.emit(EngineEvent::CaptureUpdated(CaptureActivity::default()));
        }
        seq
    }

    /// Close capture browser, wipe Chromium capture profiles/staging, delete capture cookies,
    /// and invalidate the in-memory browser cookie extraction cache.
    pub async fn capture_clear_session(&self) -> Result<()> {
        *self.capture_meta.lock() = None;
        self.capture.clear_session().await?;
        let shutting_down = self.shutting_down.load(Ordering::Acquire);
        self.drain_abandoned_browser_streams(
            if shutting_down {
                "Browser capture interrupted by shutdown."
            } else {
                "Browser capture session was cleared before download completed."
            },
            shutting_down,
        );
        let _ = clear_capture_cookies();
        clear_browser_cookie_cache();
        if !shutting_down {
            self.emit(EngineEvent::CaptureUpdated(CaptureActivity::default()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use std::time::Duration;
    use tempfile::tempdir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn test_meta(save_dir: PathBuf) -> CaptureSessionMeta {
        CaptureSessionMeta {
            orig_url: "https://host.example/file/abc".into(),
            save_dir,
            replace_download_id: None,
            grabbed_id: None,
            route_id: "direct".into(),
            route_label: String::new(),
            unwrap_mode: false,
            skip_preintercept: false,
        }
    }

    async fn wait_cond<F: FnMut() -> bool>(timeout: Duration, mut f: F) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        f()
    }

    #[test]
    fn scrub_url_for_log_strips_credentials_query_and_fragment() {
        let raw =
            "https://alice:s3cr3t@cdn.example.com/dl/file.zip?token=TOPSECRET&sig=xyz#MEGAKEY123";
        let clean = scrub_url_for_log(raw);
        assert_eq!(clean, "https://cdn.example.com/dl/file.zip");
        assert!(!clean.contains("alice"));
        assert!(!clean.contains("s3cr3t"));
        assert!(!clean.contains("TOPSECRET"));
        assert!(!clean.contains("MEGAKEY123"));
    }

    #[tokio::test]
    async fn browser_stream_cancelled_and_unexpected_close_never_stick_in_downloading() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // Case 1: Explicit CaptureEvent::Cancelled drains browser_stream_ids and marks item Failed
        let (tx1, rx1) = mpsc::unbounded_channel();
        engine.spawn_capture_event_bridge(rx1, test_meta(dl_dir.clone()));

        tx1.send(CaptureEvent::BrowserStreamStarted {
            guid: "guid-cancel-1".into(),
            url: "https://cdn.example.com/a.bin".into(),
            filename: "a.bin".into(),
            total_bytes: 1000,
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
        })
        .unwrap();

        assert!(
            wait_cond(Duration::from_secs(3), || {
                engine.coord.lock().has_browser_stream("guid-cancel-1")
            })
            .await
        );
        let dl_id1 = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-cancel-1")
            .unwrap();
        assert_eq!(
            engine.downloads.read().get(&dl_id1).unwrap().status,
            DownloadStatus::Downloading
        );

        tx1.send(CaptureEvent::Cancelled).unwrap();
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().has_any_browser_stream()
                    && engine
                        .downloads
                        .read()
                        .get(&dl_id1)
                        .map(|d| d.status == DownloadStatus::Failed && !d.error.is_empty())
                        .unwrap_or(false)
            })
            .await,
            "Cancelled capture must transition active browser-stream item out of Downloading"
        );

        // Case 2: Unexpected channel drop (capture closed without Cancelled) also drains cleanly
        let (tx2, rx2) = mpsc::unbounded_channel();
        engine.spawn_capture_event_bridge(rx2, test_meta(dl_dir.clone()));

        tx2.send(CaptureEvent::BrowserStreamStarted {
            guid: "guid-drop-2".into(),
            url: "https://cdn.example.com/b.bin".into(),
            filename: "b.bin".into(),
            total_bytes: 2000,
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
        })
        .unwrap();
        assert!(
            wait_cond(Duration::from_secs(3), || {
                engine.coord.lock().has_browser_stream("guid-drop-2")
            })
            .await
        );
        let dl_id2 = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-drop-2")
            .unwrap();

        drop(tx2);
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().has_any_browser_stream()
                    && engine
                        .downloads
                        .read()
                        .get(&dl_id2)
                        .map(|d| d.status == DownloadStatus::Failed && !d.error.is_empty())
                        .unwrap_or(false)
            })
            .await,
            "Unexpected capture close must transition browser-stream item out of Downloading"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn browser_stream_pause_and_remove_unlink_staging_path() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let meta = test_meta(dl_dir.clone());

        // Case 1: Remove while staging -> late BrowserStreamFinished must unlink staging_path
        engine.handle_browser_stream_started(
            &meta,
            "guid-rem".into(),
            "https://cdn.example.com/rem.bin".into(),
            "rem.bin".into(),
            500,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let dl_rem = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-rem")
            .unwrap();
        assert!(engine.has_active_worker(&dl_rem));
        assert!(engine.has_active_worker(&dl_rem));

        assert!(engine.remove_download(&dl_rem, true).await);

        let staged_rem = stage_dir.join("rem.part");
        fs::write(&staged_rem, b"staged-bytes-removed").unwrap();
        engine
            .handle_browser_stream_finished("guid-rem", staged_rem.clone(), "rem.bin".into(), 20)
            .await;
        assert!(
            !staged_rem.exists(),
            "staging_path MUST be unlinked when browser-stream item was removed"
        );
        assert!(!dl_dir.join("rem.bin").exists());

        // Case 2: Pause while staging -> progress ignored & staging_path unlinked on finish
        engine.handle_browser_stream_started(
            &meta,
            "guid-pause".into(),
            "https://cdn.example.com/pause.bin".into(),
            "pause.bin".into(),
            500,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let dl_pause = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-pause")
            .unwrap();
        assert!(engine.pause_download(&dl_pause));
        engine.handle_browser_stream_progress("guid-pause", 250, 500, 100.0);
        {
            let map = engine.downloads.read();
            let it = map.get(&dl_pause).unwrap();
            assert_eq!(it.status, DownloadStatus::Paused);
            assert_eq!(
                it.downloaded_bytes, 0,
                "paused webkit item must ignore late progress"
            );
        }
        let staged_pause = stage_dir.join("pause.part");
        fs::write(&staged_pause, b"staged-bytes-paused").unwrap();
        engine
            .handle_browser_stream_finished(
                "guid-pause",
                staged_pause.clone(),
                "pause.bin".into(),
                19,
            )
            .await;
        assert!(
            !staged_pause.exists(),
            "staging_path MUST be unlinked when browser-stream item was paused"
        );
        assert_eq!(
            engine.downloads.read().get(&dl_pause).unwrap().status,
            DownloadStatus::Paused
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn browser_stream_extraction_handles_shutdown_explicitly_without_false_complete() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = true;
                s.notifications = false;
            })
            .unwrap();

        let mut imp_rx = engine.subscribe_imperative();

        // Build a valid ZIP in staging
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("inner.txt", opts).unwrap();
            zw.write_all(b"hello-webkit-zip").unwrap();
            zw.finish().unwrap();
        }
        let staged_zip = stage_dir.join("bundle.zip.crdownload");
        fs::write(&staged_zip, cursor.into_inner()).unwrap();

        let meta = test_meta(dl_dir.clone());
        engine.handle_browser_stream_started(
            &meta,
            "guid-zip".into(),
            "https://cdn.example.com/bundle.zip".into(),
            "bundle.zip".into(),
            512,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let dl_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-zip")
            .unwrap();

        // Simulate shutdown occurring right as post-capture finish runs
        engine.shutting_down.store(true, Ordering::SeqCst);
        engine
            .handle_browser_stream_finished(
                "guid-zip",
                staged_zip.clone(),
                "bundle.zip".into(),
                512,
            )
            .await;

        assert!(
            !staged_zip.exists(),
            "staging file must be cleaned up on shutdown before move"
        );
        assert_ne!(
            engine.downloads.read().get(&dl_id).unwrap().status,
            DownloadStatus::Completed,
            "shutting down during browser-stream finish must NOT mark Completed"
        );
        assert!(
            imp_rx.try_recv().is_err(),
            "must NOT emit Download Complete notification on cancelled/shutdown browser stream"
        );
    }

    #[tokio::test]
    async fn superseded_capture_bridge_does_not_drain_newer_streams_or_reset_pill() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let mut ev_rx = engine.subscribe();

        // Spawn Session 1 bridge (gen = 1), then supersede it with Session 2 bridge (gen = 2)
        let (tx1, rx1) = mpsc::unbounded_channel();
        engine.spawn_capture_event_bridge(rx1, test_meta(dl_dir.clone()));
        assert_eq!(engine.capture_bridge_gen.load(Ordering::Acquire), 1);

        let (tx2, rx2) = mpsc::unbounded_channel();
        engine.spawn_capture_event_bridge(rx2, test_meta(dl_dir.clone()));
        assert_eq!(engine.capture_bridge_gen.load(Ordering::Acquire), 2);

        // Session 2 activates its capture pill and starts a live browser stream
        let active_pill = CaptureActivity {
            active: true,
            state: "streaming".into(),
            label: "Downloading file.bin".into(),
            ..CaptureActivity::default()
        };
        tx2.send(CaptureEvent::Activity(active_pill)).unwrap();
        tx2.send(CaptureEvent::BrowserStreamStarted {
            guid: "guid-s2-live".into(),
            url: "https://cdn.example.com/s2.bin".into(),
            filename: "s2.bin".into(),
            total_bytes: 4096,
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
        })
        .unwrap();

        assert!(
            wait_cond(Duration::from_secs(3), || {
                engine.coord.lock().has_browser_stream("guid-s2-live")
            })
            .await
        );
        let dl_id2 = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-s2-live")
            .unwrap();

        // Drain events emitted by Session 2 startup
        while ev_rx.try_recv().is_ok() {}

        // Superseded Session 1 sends stale Activity(idle) + Cancelled and closes (EOF)
        tx1.send(CaptureEvent::Activity(CaptureActivity::default()))
            .unwrap();
        tx1.send(CaptureEvent::Cancelled).unwrap();
        drop(tx1);

        // Wait until superseded bridge #1 finishes
        assert!(
            wait_cond(Duration::from_secs(3), || {
                let h = engine.capture_bridge_handles.lock();
                h.first().map(|j| j.is_finished()).unwrap_or(true)
            })
            .await
        );

        // Session 2's live browser stream & capture pill MUST be completely untouched!
        assert!(
            engine.coord.lock().has_browser_stream("guid-s2-live"),
            "superseded bridge Cancelled/EOF must NOT drain live browser_stream_ids"
        );
        {
            let map = engine.downloads.read();
            let it = map.get(&dl_id2).unwrap();
            assert_eq!(it.status, DownloadStatus::Downloading);
            assert!(it.error.is_empty());
        }
        while let Ok(ev) = ev_rx.try_recv() {
            if let EngineEvent::CaptureUpdated(act) = ev {
                assert!(
                    act.active,
                    "superseded bridge must NOT emit CaptureActivity::default() resetting active pill"
                );
            }
        }

        // Now supersede Session 2 with Session 3 (gen = 3) and close Session 2 via EOF (no Cancelled)
        let (tx3, rx3) = mpsc::unbounded_channel();
        engine.spawn_capture_event_bridge(rx3, test_meta(dl_dir.clone()));
        assert_eq!(engine.capture_bridge_gen.load(Ordering::Acquire), 3);
        drop(tx2);

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            engine.coord.lock().has_browser_stream("guid-s2-live"),
            "superseded bridge EOF must NOT drain live browser_stream_ids"
        );
        assert_eq!(
            engine.downloads.read().get(&dl_id2).unwrap().status,
            DownloadStatus::Downloading
        );

        // Cancelling the CURRENT bridge (gen = 3) DOES drain cleanly and resets the pill
        tx3.send(CaptureEvent::Cancelled).unwrap();
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().has_any_browser_stream()
                    && engine
                        .downloads
                        .read()
                        .get(&dl_id2)
                        .map(|d| d.status == DownloadStatus::Failed)
                        .unwrap_or(false)
            })
            .await
        );
        let mut saw_idle_pill = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if let EngineEvent::CaptureUpdated(act) = ev
                && !act.active
            {
                saw_idle_pill = true;
            }
        }
        assert!(
            saw_idle_pill,
            "current bridge Cancelled must emit idle CaptureActivity::default()"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn preintercept_registers_verdict_before_queued_and_rejects_on_failed_force_start() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // Case 1: `force_start_download` fails because engine is shutting down ->
        // verdict_tx MUST be immediately removed and receive Rejected (never hang Chromium!).
        engine.shutting_down.store(true, Ordering::SeqCst);
        let (vtx1, vrx1) = oneshot::channel();
        let res1 = engine
            .handle_preintercept_download(
                &test_meta(dl_dir.clone()),
                "https://cdn.example.com/file.bin".into(),
                "file.bin".into(),
                String::new(),
                String::new(),
                String::new(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(vtx1),
            )
            .await;
        assert!(
            res1.is_none(),
            "handle_preintercept_download must return None on shutdown early return"
        );
        assert!(
            engine.preintercept_txs.lock().is_empty(),
            "preintercept_txs must not leak when force_start_download returns false"
        );
        let verdict1 = tokio::time::timeout(Duration::from_secs(1), vrx1)
            .await
            .expect("verdict channel must resolve immediately instead of hanging")
            .expect("verdict sender must send explicit Rejected verdict");
        assert_eq!(
            verdict1,
            CapturePreInterceptVerdict::Rejected {
                reason: "engine shutting down".into()
            }
        );

        assert!(
            engine.downloads.read().is_empty(),
            "handle_preintercept_download must not insert into downloads during shutdown"
        );
        assert!(
            engine.db.load_downloads().unwrap().is_empty(),
            "handle_preintercept_download must not persist to SQLite during shutdown"
        );

        // Case 2: With replace_download_id and shutting_down=true, existing item MUST NOT be
        // mutated in memory or SQLite, and verdict_tx is immediately rejected cleanly.
        let mut existing = DownloadItem::new(
            "https://host.example/file/abc".into(),
            "old.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        existing.status = DownloadStatus::Failed;
        existing.error = "prior failure".into();
        let rep_id = existing.id.clone();
        engine.db.upsert_download(&existing, true).unwrap();
        engine.downloads.write().insert(rep_id.clone(), existing);

        let mut meta_rep = test_meta(dl_dir.clone());
        meta_rep.replace_download_id = Some(rep_id.clone());

        let (vtx2, vrx2) = oneshot::channel();
        let res2 = engine
            .handle_preintercept_download(
                &meta_rep,
                "https://cdn.example.com/new.bin".into(),
                "new.bin".into(),
                String::new(),
                String::new(),
                String::new(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(vtx2),
            )
            .await;
        assert!(res2.is_none());
        assert!(engine.preintercept_txs.lock().is_empty());
        let verdict2 = tokio::time::timeout(Duration::from_secs(1), vrx2)
            .await
            .expect("replace verdict channel must resolve immediately")
            .expect("replace verdict sender must send Rejected");
        assert_eq!(
            verdict2,
            CapturePreInterceptVerdict::Rejected {
                reason: "engine shutting down".into()
            }
        );
        {
            let map = engine.downloads.read();
            let it = map.get(&rep_id).unwrap();
            assert_eq!(it.status, DownloadStatus::Failed);
            assert_eq!(it.filename, "old.bin");
            assert_eq!(it.error, "prior failure");
        }
        let db_rep = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == rep_id)
            .unwrap();
        assert_eq!(db_rep.status, DownloadStatus::Failed);
        assert_eq!(db_rep.filename, "old.bin");

        // Case 3: Active engine with background scheduler running -> pre-intercept verdict
        // is guaranteed registered BEFORE the Queued item is visible to the scheduler or worker!
        let engine2 = AetherEngine::open(&dir.path().join("aether2.db")).unwrap();
        engine2
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();
        engine2.start_background_tasks();

        // Point to an immediately-failing loopback closed port so worker exits quickly and
        // MUST find `verdict_tx` already registered in `preintercept_txs`!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let (vtx3, vrx3) = oneshot::channel();
        let res3 = engine2
            .handle_preintercept_download(
                &test_meta(dl_dir.clone()),
                format!("http://127.0.0.1:{closed_port}/dead.bin"),
                "dead.bin".into(),
                String::new(),
                String::new(),
                String::new(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(vtx3),
            )
            .await;
        assert!(res3.is_some());

        let verdict3 = tokio::time::timeout(Duration::from_secs(5), vrx3)
            .await
            .expect("worker must deliver pre-intercept verdict without missing registration window")
            .expect("verdict must be sent");
        assert!(
            matches!(verdict3, CapturePreInterceptVerdict::Rejected { .. }),
            "expected Rejected verdict on failed transfer, got {:?}",
            verdict3
        );
        assert!(engine2.preintercept_txs.lock().is_empty());

        engine2.shutdown().await;
    }

    #[tokio::test]
    async fn capture_created_items_deduplicate_against_tracked_and_disk() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // Seed a Completed tracked item owning `clip.mp4` (not present on disk)
        // plus an unrelated on-disk file `clip (1).mp4`.
        let mut existing = DownloadItem::new(
            "https://example.com/old/clip.mp4".into(),
            "clip.mp4".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        existing.status = DownloadStatus::Completed;
        let existing_id = existing.id.clone();
        engine.db.upsert_download(&existing, true).unwrap();
        engine
            .downloads
            .write()
            .insert(existing_id.clone(), existing);
        fs::write(dl_dir.join("clip (1).mp4"), b"existing-on-disk").unwrap();

        // 1. Pre-intercept creates a NEW download item -> must deduplicate to `clip (2).mp4`
        //    (Use a closed loopback port so the spawned worker exits locally without external I/O.)
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let (vtx, vrx) = oneshot::channel();
        let res_dedup = engine
            .handle_preintercept_download(
                &test_meta(dl_dir.clone()),
                format!("http://127.0.0.1:{closed_port}/new/clip.mp4"),
                "clip.mp4".into(),
                String::new(),
                String::new(),
                String::new(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(vtx),
            )
            .await;
        assert!(res_dedup.is_some());
        let _ = tokio::time::timeout(Duration::from_secs(5), vrx)
            .await
            .expect("closed-port worker must finish promptly");
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await
        );

        let pre_id = {
            let map = engine.downloads.read();
            let created = map
                .values()
                .find(|d| d.id != existing_id && d.quality_label == "Captured")
                .expect("preintercept item must be created");
            assert_eq!(
                created.filename, "clip (2).mp4",
                "handle_preintercept_download must deduplicate against tracked items and disk"
            );
            created.id.clone()
        };

        // 2. BrowserStreamStarted creates a NEW download item -> must deduplicate to `clip (3).mp4`
        engine.handle_browser_stream_started(
            &test_meta(dl_dir.clone()),
            "guid-dedup".into(),
            "https://cdn.example.com/stream/clip.mp4".into(),
            "clip.mp4".into(),
            128,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let stream_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-dedup")
            .unwrap();
        assert_eq!(
            engine.downloads.read().get(&stream_id).unwrap().filename,
            "clip (3).mp4",
            "handle_browser_stream_started must deduplicate against tracked items and disk"
        );

        // 3. BrowserStreamFinished carrying raw `clip.mp4` must ALSO avoid tracked collisions!
        let staged = stage_dir.join("clip.part");
        fs::write(&staged, b"streamed-video-bytes").unwrap();
        engine
            .handle_browser_stream_finished("guid-dedup", staged.clone(), "clip.mp4".into(), 20)
            .await;
        assert_eq!(
            engine.downloads.read().get(&stream_id).unwrap().filename,
            "clip (3).mp4"
        );
        assert!(dl_dir.join("clip (3).mp4").is_file());
        assert_eq!(
            engine.downloads.read().get(&existing_id).unwrap().filename,
            "clip.mp4"
        );
        assert_eq!(
            engine.downloads.read().get(&pre_id).unwrap().filename,
            "clip (2).mp4"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn superseded_session_seq_bridge_does_not_drain_before_bridge_gen_advances() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let seq0 = engine.capture.session_seq();
        let (tx1, rx1) = mpsc::unbounded_channel();
        engine.spawn_capture_event_bridge(rx1, test_meta(dl_dir.clone()));
        assert_eq!(engine.capture_bridge_gen.load(Ordering::Acquire), 1);

        tx1.send(CaptureEvent::BrowserStreamStarted {
            guid: "guid-seq-race".into(),
            url: "https://cdn.example.com/seq.bin".into(),
            filename: "seq.bin".into(),
            total_bytes: 2048,
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
        })
        .unwrap();
        assert!(
            wait_cond(Duration::from_secs(3), || {
                engine.coord.lock().has_browser_stream("guid-seq-race")
            })
            .await
        );
        let dl_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-seq-race")
            .unwrap();

        // Simulate `start_capture(req).await` advancing `session_seq` BEFORE `spawn_capture_event_bridge`
        // increments `capture_bridge_gen` (capture_bridge_gen stays 1 == my_gen).
        let seq1 = engine.capture.cancel().await;
        assert!(seq1 > seq0);
        assert_eq!(engine.capture_bridge_gen.load(Ordering::Acquire), 1);
        assert!(!engine.capture.has_active_stream());

        // Old bridge observes EOF while capture_bridge_gen is still equal to its my_gen
        drop(tx1);
        assert!(
            wait_cond(Duration::from_secs(3), || {
                let h = engine.capture_bridge_handles.lock();
                h.first().map(|j| j.is_finished()).unwrap_or(true)
            })
            .await
        );

        assert!(
            engine.coord.lock().has_browser_stream("guid-seq-race"),
            "old bridge whose session_seq was superseded MUST NOT drain browser_stream_ids even before capture_bridge_gen advances"
        );
        assert_eq!(
            engine.downloads.read().get(&dl_id).unwrap().status,
            DownloadStatus::Downloading
        );

        // Conversely, a current bridge at `seq1` whose session_seq has NOT been superseded DOES drain on EOF
        let (tx2, rx2) = mpsc::unbounded_channel();
        engine.spawn_capture_event_bridge(rx2, test_meta(dl_dir.clone()));
        assert_eq!(engine.capture_bridge_gen.load(Ordering::Acquire), 2);
        drop(tx2);

        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().has_any_browser_stream()
                    && engine
                        .downloads
                        .read()
                        .get(&dl_id)
                        .map(|d| d.status == DownloadStatus::Failed)
                        .unwrap_or(false)
            })
            .await,
            "current bridge with matching session_seq should still drain on unexpected EOF"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn browser_stream_failed_does_not_deadlock_marks_failed_and_cleans_tokens() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let (tx, rx) = mpsc::unbounded_channel();
        engine.spawn_capture_event_bridge(rx, test_meta(dl_dir.clone()));

        tx.send(CaptureEvent::BrowserStreamStarted {
            guid: "guid-fail-1".into(),
            url: "https://cdn.example.com/fail.bin".into(),
            filename: "fail.bin".into(),
            total_bytes: 4096,
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
        })
        .unwrap();

        assert!(
            wait_cond(Duration::from_secs(3), || {
                engine.coord.lock().has_browser_stream("guid-fail-1")
            })
            .await
        );
        let dl_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-fail-1")
            .unwrap();
        assert!(engine.has_active_worker(&dl_id));
        assert!(engine.has_active_worker(&dl_id));
        assert!(engine.has_active_worker(&dl_id));

        // Sending BrowserStreamFailed must NOT self-deadlock on worker_run_ids,
        // must transition the live Downloading item to Failed, and must clean up all tokens.
        tx.send(CaptureEvent::BrowserStreamFailed {
            guid: "guid-fail-1".into(),
            error: "Network connection reset".into(),
        })
        .unwrap();

        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().has_browser_stream("guid-fail-1")
                    && !engine.has_active_worker(&dl_id)
                    && !engine.has_active_worker(&dl_id)
                    && !engine.has_active_worker(&dl_id)
                    && !engine.coord.lock().last_progress_at(&dl_id).is_some()
                    && engine
                        .downloads
                        .read()
                        .get(&dl_id)
                        .map(|d| {
                            d.status == DownloadStatus::Failed
                                && d.error.contains("Network connection reset")
                        })
                        .unwrap_or(false)
            })
            .await,
            "BrowserStreamFailed must complete without deadlocking, mark Failed, and clean up tokens"
        );

        let db_item = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_id)
            .unwrap();
        assert_eq!(db_item.status, DownloadStatus::Failed);
        assert!(db_item.error.contains("Network connection reset"));

        // Concurrent non-Downloading status (e.g. Paused) must NOT be clobbered back to Failed.
        let mut paused_item = DownloadItem::new(
            "https://cdn.example.com/paused.bin".into(),
            "paused.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        paused_item.engine = "webkit".into();
        paused_item.status = DownloadStatus::Paused;
        let paused_id = paused_item.id.clone();
        engine.db.upsert_download(&paused_item, true).unwrap();
        {
            let mut map = engine.downloads.write();
            map.insert(paused_id.clone(), paused_item);
            engine
                .coord
                .lock()
                .bind_browser_stream("guid-paused-race".into(), paused_id.clone());
        }
        engine.handle_browser_stream_failed("guid-paused-race", "late browser error");
        assert!(!engine.coord.lock().has_browser_stream("guid-paused-race"));
        assert_eq!(
            engine.downloads.read().get(&paused_id).unwrap().status,
            DownloadStatus::Paused,
            "handle_browser_stream_failed must not clobber a non-Downloading item back to Failed"
        );

        drop(tx);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn drain_abandoned_browser_streams_respects_lock_ordering_and_preserves_non_downloading()
    {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        let meta = test_meta(dl_dir.clone());

        // 1. Live `Downloading` browser stream -> should be drained, marked Failed, and cleaned up.
        engine.handle_browser_stream_started(
            &meta,
            "guid-live".into(),
            "https://cdn.example.com/live.bin".into(),
            "live.bin".into(),
            1024,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let live_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-live")
            .unwrap();

        // 2. Non-`Downloading` items (Paused & Extracting) that still have active worker tokens
        //    and a stale `browser_stream_ids` entry -> MUST NOT be clobbered or have tokens wiped!
        let mut paused_item = DownloadItem::new(
            "https://cdn.example.com/paused.bin".into(),
            "paused.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        paused_item.engine = "webkit".into();
        paused_item.status = DownloadStatus::Paused;
        let paused_id = paused_item.id.clone();
        engine.db.upsert_download(&paused_item, true).unwrap();
        engine
            .downloads
            .write()
            .insert(paused_id.clone(), paused_item);
        let reg_paused = engine.register_worker_task(&paused_id);
        let guard_paused = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            paused_id.clone(),
            reg_paused.run_id,
            reg_paused.exit_guard,
        );
        engine
            .coord
            .lock()
            .bind_browser_stream("guid-stale-paused".into(), paused_id.clone());

        let mut ext_item = DownloadItem::new(
            "https://cdn.example.com/archive.zip".into(),
            "archive.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        ext_item.engine = "webkit".into();
        ext_item.status = DownloadStatus::Extracting;
        let ext_id = ext_item.id.clone();
        engine.db.upsert_download(&ext_item, true).unwrap();
        engine.downloads.write().insert(ext_id.clone(), ext_item);
        let reg_ext = engine.register_worker_task(&ext_id);
        let guard_ext = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            ext_id.clone(),
            reg_ext.run_id,
            reg_ext.exit_guard,
        );
        engine
            .coord
            .lock()
            .bind_browser_stream("guid-stale-ext".into(), ext_id.clone());

        // 3. Detached/paused browser stream that was restarted with a fresh active worker ->
        //    detached by `pause_download`, must remain completely untouched by drain.
        engine.handle_browser_stream_started(
            &meta,
            "guid-detached".into(),
            "https://cdn.example.com/detached.bin".into(),
            "detached.bin".into(),
            2048,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let detached_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-detached")
            .unwrap();
        assert!(engine.pause_download(&detached_id));
        assert!(!engine.coord.lock().has_browser_stream("guid-detached"));
        let reg_restarted = {
            let mut map = engine.downloads.write();
            map.get_mut(&detached_id).unwrap().status = DownloadStatus::Downloading;
            engine.register_worker_task(&detached_id)
        };
        let guard_restarted = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            detached_id.clone(),
            reg_restarted.run_id,
            reg_restarted.exit_guard,
        );

        // 4. Orphan `dl_id` missing from `downloads` but present in `browser_stream_ids` and
        //    token maps -> drain MUST still clean up its stale worker tokens cleanly.
        let missing_id = "dl-missing-orphan".to_string();
        let _ = engine.register_browser_stream_tokens(&missing_id);
        engine
            .coord
            .lock()
            .bind_browser_stream("guid-missing".into(), missing_id.clone());

        // 5. Verify strict lock ordering (`downloads.write()` acquired BEFORE draining
        //    `browser_stream_ids`): while another thread holds `downloads.write()`, calling
        //    `drain_abandoned_browser_streams` MUST NOT drain `browser_stream_ids` early or deadlock.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let eng_lock = Arc::clone(&engine);
        let holder = std::thread::spawn(move || {
            let _guard = eng_lock.downloads.write();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            // Verify `browser_stream_ids` is still untouched while we hold `downloads.write()`.
            let still_present = eng_lock.coord.lock().has_browser_stream("guid-live");
            drop(_guard);
            still_present
        });
        locked_rx.recv().unwrap();

        let eng_drain = Arc::clone(&engine);
        let drainer = tokio::task::spawn_blocking(move || {
            eng_drain.drain_abandoned_browser_streams("capture session cancelled", false);
        });

        // Give `drainer` time to enter `drain_abandoned_browser_streams` and block on `downloads.write()`.
        tokio::time::sleep(Duration::from_millis(40)).await;
        release_tx.send(()).unwrap();

        let saw_unmodified_under_lock = tokio::task::spawn_blocking(move || holder.join().unwrap())
            .await
            .unwrap();
        assert!(
            saw_unmodified_under_lock,
            "drain_abandoned_browser_streams MUST acquire downloads.write() BEFORE draining browser_stream_ids"
        );
        tokio::time::timeout(Duration::from_secs(3), drainer)
            .await
            .expect("drain_abandoned_browser_streams must not deadlock")
            .unwrap();

        // Post-conditions:
        assert!(!engine.coord.lock().has_any_browser_stream());

        // 1. Live Downloading item transitioned to Failed and its tokens were cleaned up.
        {
            let map = engine.downloads.read();
            let live = map.get(&live_id).unwrap();
            assert_eq!(live.status, DownloadStatus::Failed);
            assert_eq!(live.error, "capture session cancelled");
            assert_eq!(live.speed_bps, 0.0);
        }
        assert!(!engine.has_active_worker(&live_id));
        assert!(!engine.has_active_worker(&live_id));
        assert!(!engine.has_active_worker(&live_id));
        assert!(!engine.coord.lock().last_progress_at(&live_id).is_some());

        // 2. Non-Downloading items were NOT clobbered and their active worker tokens remain intact.
        assert_eq!(
            engine.downloads.read().get(&paused_id).unwrap().status,
            DownloadStatus::Paused
        );
        assert!(
            engine
                .downloads
                .read()
                .get(&paused_id)
                .unwrap()
                .error
                .is_empty()
        );
        assert!(engine.is_current_worker(&paused_id, reg_paused.run_id));
        assert!(engine.has_active_worker(&paused_id));
        assert!(engine.has_active_worker(&paused_id));

        assert_eq!(
            engine.downloads.read().get(&ext_id).unwrap().status,
            DownloadStatus::Extracting
        );
        assert!(
            engine
                .downloads
                .read()
                .get(&ext_id)
                .unwrap()
                .error
                .is_empty()
        );
        assert!(engine.is_current_worker(&ext_id, reg_ext.run_id));
        assert!(engine.has_active_worker(&ext_id));
        assert!(engine.has_active_worker(&ext_id));

        // 3. Detached/restarted item stayed Downloading with its active worker tokens intact.
        assert_eq!(
            engine.downloads.read().get(&detached_id).unwrap().status,
            DownloadStatus::Downloading
        );
        assert!(engine.is_current_worker(&detached_id, reg_restarted.run_id));
        assert!(engine.has_active_worker(&detached_id));
        assert!(engine.has_active_worker(&detached_id));

        // 4. Orphan missing-from-downloads entry had its stale worker tokens cleaned up.
        assert!(!engine.has_active_worker(&missing_id));
        assert!(!engine.has_active_worker(&missing_id));
        assert!(!engine.has_active_worker(&missing_id));
        assert!(!engine.coord.lock().last_progress_at(&missing_id).is_some());

        // 6. Verify `as_paused = true` (shutdown mode) marks Downloading item Paused & cleans tokens.
        engine.handle_browser_stream_started(
            &meta,
            "guid-shutdown".into(),
            "https://cdn.example.com/shutdown.bin".into(),
            "shutdown.bin".into(),
            512,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let shutdown_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-shutdown")
            .unwrap();
        engine.drain_abandoned_browser_streams("shutdown interrupted", true);
        assert_eq!(
            engine.downloads.read().get(&shutdown_id).unwrap().status,
            DownloadStatus::Paused
        );
        assert!(!engine.has_active_worker(&shutdown_id));
        assert!(!engine.has_active_worker(&shutdown_id));

        drop(guard_paused);
        drop(guard_ext);
        drop(guard_restarted);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn handle_capture_cooldown_excludes_dual_stack_routes_when_checking_alternates() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        // Force dual-stack availability so the test is deterministic even on IPv4-only hosts.
        engine.proxies.set_dual_stack_available(true);
        let settings = engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.proxy_mode = "auto_rotate".into();
                s.proxy_capture_affinity = true;
                s.dual_stack_failover = true;
                s.auto_discover_local_proxies = false;
                s.notifications = false;
            })
            .unwrap();
        assert!(engine.proxies.list_entries().is_empty());

        let url = "https://rapidgator.net/file/abc123/test.zip";
        let hk = host_key_from_url(url);
        assert!(!hk.is_empty());

        // Sanity check: without excluding `direct_ipv4`/`direct_ipv6`, dual-stack failover makes
        // `has_alternate_route` return `true` (which is valid for HTTP workers, NOT Chromium).
        let only_direct: HashSet<String> = ["direct".to_string()].into_iter().collect();
        assert!(
            engine.has_alternate_route(&settings, &hk, url, "", &only_direct),
            "dual-stack failover should offer direct_ipv6 when not excluded"
        );

        // Excluding `direct`, `direct_ipv4`, and `direct_ipv6` with 0 usable proxies MUST return false.
        let capture_excluded: HashSet<String> = [
            "direct".to_string(),
            "direct_ipv4".to_string(),
            "direct_ipv6".to_string(),
        ]
        .into_iter()
        .collect();
        assert!(
            !engine.has_alternate_route(&settings, &hk, url, "", &capture_excluded),
            "capture route check must return false when only dual-stack local_address routes remain"
        );

        // End-to-end `handle_capture_cooldown`: must NOT trigger spurious rotation toast or bump
        // rotation counter, and MUST emit the `"Host Cooldown Active"` warning toast instead.
        let mut ev_rx = engine.subscribe_imperative();
        let mut meta = test_meta(dl_dir);
        meta.orig_url = url.into();
        meta.route_id = "direct".into();

        engine
            .handle_capture_cooldown(&meta, url, &hk, 60, "Wait 60 seconds before next download")
            .await;

        let mut saw_rotating_toast = false;
        let mut saw_cooldown_warning = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if let EngineEvent::Toast { kind, title, .. } = ev {
                if title == "Rotating Capture Proxy" {
                    saw_rotating_toast = true;
                }
                if kind == "warning" && title == "Host Cooldown Active" {
                    saw_cooldown_warning = true;
                }
            }
        }
        assert!(
            !saw_rotating_toast,
            "handle_capture_cooldown must NOT emit spurious Rotating Capture Proxy toast on dual-stack host with 0 proxies"
        );
        assert!(
            saw_cooldown_warning,
            "handle_capture_cooldown must emit Host Cooldown Active warning toast when no capture proxy exists"
        );
        let rot_count = engine
            .capture_rot_state
            .lock()
            .get(url)
            .map(|(_, c)| *c)
            .unwrap_or(0);
        assert_eq!(rot_count, 0, "capture rotation count must remain 0");

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn browser_stream_finish_respects_lock_order_and_does_not_stall_event_bridge() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = false;
                s.notifications = false;
            })
            .unwrap();

        let meta = test_meta(dl_dir.clone());
        engine.handle_browser_stream_started(
            &meta,
            "guid-lock-order".into(),
            "https://cdn.example.com/ordered.bin".into(),
            "ordered.bin".into(),
            12,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let dl_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-lock-order")
            .unwrap();
        let staged = stage_dir.join("ordered.part");
        fs::write(&staged, b"ordered-data").unwrap();

        // 1. Verify strict `downloads -> browser_stream_ids` lock ordering: while another thread
        //    holds `downloads.write()`, `claim_browser_stream_finish` must block on `downloads.read()`
        //    BEFORE removing `guid-lock-order` from `browser_stream_ids` and must never deadlock.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let eng_hold = Arc::clone(&engine);
        let holder = std::thread::spawn(move || {
            let _guard = eng_hold.downloads.write();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            let still_tracked = eng_hold.coord.lock().has_browser_stream("guid-lock-order");
            drop(_guard);
            still_tracked
        });
        locked_rx.recv().unwrap();

        let eng_claim = Arc::clone(&engine);
        let staged_clone = staged.clone();
        let claimer = tokio::task::spawn_blocking(move || {
            eng_claim.claim_browser_stream_finish(
                "guid-lock-order",
                staged_clone,
                "ordered.bin".into(),
                12,
            )
        });

        tokio::time::sleep(Duration::from_millis(40)).await;
        release_tx.send(()).unwrap();

        let saw_unmodified = tokio::task::spawn_blocking(move || holder.join().unwrap())
            .await
            .unwrap();
        assert!(
            saw_unmodified,
            "claim_browser_stream_finish MUST acquire downloads.read() BEFORE removing guid from browser_stream_ids"
        );
        let claimed = tokio::time::timeout(Duration::from_secs(3), claimer)
            .await
            .expect("claim_browser_stream_finish must not deadlock")
            .unwrap()
            .expect("live browser stream should be claimed");
        assert!(!engine.coord.lock().has_browser_stream("guid-lock-order"));
        assert!(
            engine.coord.lock().active_task_count(&dl_id) > 0,
            "claimed browser stream must immediately register active_tasks barrier"
        );
        engine.finish_claimed_browser_stream(claimed).await;
        assert_eq!(
            engine.downloads.read().get(&dl_id).unwrap().status,
            DownloadStatus::Completed
        );
        assert_eq!(
            fs::read(dl_dir.join("ordered.bin")).unwrap(),
            b"ordered-data"
        );

        // 2. Verify `spawn_capture_event_bridge` claims inline and spawns finish off the bridge
        //    loop so subsequent events (`Activity`) are processed immediately even if a prior
        //    worker barrier holds `finish_claimed_browser_stream`!
        let (tx, rx) = mpsc::unbounded_channel();
        let mut ev_rx = engine.subscribe();
        engine.spawn_capture_event_bridge(rx, meta.clone());

        tx.send(CaptureEvent::BrowserStreamStarted {
            guid: "guid-bridge-async".into(),
            url: "https://cdn.example.com/async.bin".into(),
            filename: "async.bin".into(),
            total_bytes: 10,
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
        })
        .unwrap();
        assert!(
            wait_cond(Duration::from_secs(2), || {
                engine.coord.lock().has_browser_stream("guid-bridge-async")
            })
            .await
        );
        let async_dl_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-bridge-async")
            .unwrap();
        // Attach a synthetic prior task barrier on `async_dl_id` so `finish_claimed_browser_stream`
        // waits on `prior_exits` until we release it.
        let blocker_reg = engine.register_worker_task(&async_dl_id);
        let blocker_guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            async_dl_id.clone(),
            blocker_reg.run_id,
            blocker_reg.exit_guard,
        );

        let staged2 = stage_dir.join("async.part");
        fs::write(&staged2, b"async-body").unwrap();
        tx.send(CaptureEvent::BrowserStreamFinished {
            guid: "guid-bridge-async".into(),
            staging_path: staged2,
            filename: "async.bin".into(),
            total_bytes: 10,
        })
        .unwrap();
        // Immediately follow with an Activity event that would stall if the bridge awaited finish inline.
        tx.send(CaptureEvent::Activity(CaptureActivity {
            active: true,
            state: "bridge-alive".into(),
            ..CaptureActivity::default()
        }))
        .unwrap();

        let saw_activity = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(EngineEvent::CaptureUpdated(act)) = ev_rx.recv().await
                    && act.state == "bridge-alive"
                {
                    return true;
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            saw_activity,
            "capture event bridge must stay responsive while browser-stream finish runs asynchronously"
        );
        // Release the prior barrier so finish completes cleanly.
        drop(blocker_guard);
        assert!(
            wait_cond(Duration::from_secs(3), || {
                engine
                    .downloads
                    .read()
                    .get(&async_dl_id)
                    .map(|d| d.status == DownloadStatus::Completed)
                    .unwrap_or(false)
            })
            .await
        );

        drop(tx);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn finish_claimed_browser_stream_preserves_file_on_shutdown_and_cleans_orphan_on_supersede()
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
                s.auto_extract = false;
                s.notifications = false;
            })
            .unwrap();
        let meta = test_meta(dl_dir.clone());

        // 1. Graceful shutdown AFTER staging->final move on a regular file:
        //    `final_dest` MUST be preserved on disk and persisted as `Completed` in SQLite!
        engine.handle_browser_stream_started(
            &meta,
            "guid-sd-bin".into(),
            "https://cdn.example.com/movie.bin".into(),
            "movie.bin".into(),
            16,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_bin = stage_dir.join("movie.part");
        fs::write(&staged_bin, b"0123456789abcdef").unwrap();
        let claimed_bin = engine
            .claim_browser_stream_finish("guid-sd-bin", staged_bin.clone(), "movie.bin".into(), 16)
            .expect("should claim live browser stream");
        let final_bin = dl_dir.join("movie.bin");
        fs::rename(&staged_bin, &final_bin).unwrap();

        // Simulate `shutdown()` setting both `shutting_down` and `cancel_tok` after the move.
        engine.shutting_down.store(true, Ordering::Release);
        claimed_bin.cancel_tok.store(true, Ordering::Release);
        assert!(
            !engine.finalize_moved_browser_stream(
                &claimed_bin.dl_id,
                claimed_bin.run_id,
                &claimed_bin.cancel_tok,
                &claimed_bin.save_dir,
                "movie.bin",
                &final_bin,
                16,
            ),
            "shutdown path must finish without starting extraction"
        );
        assert_eq!(
            fs::read(&final_bin).unwrap(),
            b"0123456789abcdef",
            "graceful shutdown MUST NOT delete completed final_dest"
        );
        {
            let mem = engine
                .downloads
                .read()
                .get(&claimed_bin.dl_id)
                .unwrap()
                .clone();
            assert_eq!(mem.status, DownloadStatus::Completed);
            assert!(mem.completed_at.is_some());
            assert_eq!(mem.downloaded_bytes, 16);
        }
        let db_bin = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == claimed_bin.dl_id)
            .unwrap();
        assert_eq!(db_bin.status, DownloadStatus::Completed);
        assert!(db_bin.completed_at.is_some());
        drop(claimed_bin);

        // 2. Graceful shutdown AFTER staging->final move on an auto-extract archive:
        //    `final_dest` MUST be preserved on disk and persisted as `Extracting` for recovery!
        engine.shutting_down.store(false, Ordering::Release);
        engine
            .update_settings(|s| {
                s.auto_extract = true;
            })
            .unwrap();
        engine.handle_browser_stream_started(
            &meta,
            "guid-sd-zip".into(),
            "https://cdn.example.com/bundle.zip".into(),
            "bundle.zip".into(),
            12,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_zip = stage_dir.join("bundle.part");
        fs::write(&staged_zip, b"PK-zip-bytes").unwrap();
        let claimed_zip = engine
            .claim_browser_stream_finish("guid-sd-zip", staged_zip.clone(), "bundle.zip".into(), 12)
            .expect("should claim live zip browser stream");
        let final_zip = dl_dir.join("bundle.zip");
        fs::rename(&staged_zip, &final_zip).unwrap();

        engine.shutting_down.store(true, Ordering::Release);
        claimed_zip.cancel_tok.store(true, Ordering::Release);
        assert!(!engine.finalize_moved_browser_stream(
            &claimed_zip.dl_id,
            claimed_zip.run_id,
            &claimed_zip.cancel_tok,
            &claimed_zip.save_dir,
            "bundle.zip",
            &final_zip,
            12,
        ));
        assert_eq!(
            fs::read(&final_zip).unwrap(),
            b"PK-zip-bytes",
            "graceful shutdown MUST preserve auto-extract archive on disk"
        );
        let db_zip = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == claimed_zip.dl_id)
            .unwrap();
        assert_eq!(db_zip.status, DownloadStatus::Extracting);
        assert!(db_zip.completed_at.is_none());
        drop(claimed_zip);

        // 3. Non-shutdown cancelled/redownloaded worker (`cancel_tok == true`) MUST clean up its
        //    orphaned `final_dest` when no other item owns `(save_dir, final_name)`!
        engine.shutting_down.store(false, Ordering::Release);
        engine.handle_browser_stream_started(
            &meta,
            "guid-superseded".into(),
            "https://cdn.example.com/orphan.bin".into(),
            "orphan.bin".into(),
            11,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_orphan = stage_dir.join("orphan.part");
        fs::write(&staged_orphan, b"orphan-data").unwrap();
        let claimed_orphan = engine
            .claim_browser_stream_finish(
                "guid-superseded",
                staged_orphan.clone(),
                "orphan.bin".into(),
                11,
            )
            .expect("should claim orphan stream");
        let final_orphan = dl_dir.join("orphan.bin");
        fs::rename(&staged_orphan, &final_orphan).unwrap();

        // Simulate `redownload_item` / `remove_download` cancelling `claimed_orphan` and spawning
        // a fresh worker while item is still `Downloading`.
        claimed_orphan.cancel_tok.store(true, Ordering::Release);
        let new_reg = engine.register_worker_task(&claimed_orphan.dl_id);
        let new_guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            claimed_orphan.dl_id.clone(),
            new_reg.run_id,
            new_reg.exit_guard,
        );
        assert!(claimed_orphan.cancel_tok.load(Ordering::Acquire));
        assert!(!engine.finalize_moved_browser_stream(
            &claimed_orphan.dl_id,
            claimed_orphan.run_id,
            &claimed_orphan.cancel_tok,
            &claimed_orphan.save_dir,
            "orphan.bin",
            &final_orphan,
            11,
        ));
        assert!(
            fs::symlink_metadata(&final_orphan).is_err(),
            "cancelled non-shutdown browser-stream worker must clean up orphaned final_dest"
        );
        drop(new_guard);
        drop(claimed_orphan);

        // 4. Cancelled non-shutdown worker MUST preserve `final_dest` if a sibling owns it!
        engine.handle_browser_stream_started(
            &meta,
            "guid-sibling-owned".into(),
            "https://cdn.example.com/shared.bin".into(),
            "shared.bin".into(),
            11,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_shared = stage_dir.join("shared.part");
        fs::write(&staged_shared, b"sibling-doc").unwrap();
        let claimed_shared = engine
            .claim_browser_stream_finish(
                "guid-sibling-owned",
                staged_shared.clone(),
                "shared.bin".into(),
                11,
            )
            .expect("should claim shared stream");
        let final_shared = dl_dir.join("shared.bin");
        fs::rename(&staged_shared, &final_shared).unwrap();
        let mut sibling = DownloadItem::new(
            "https://mirror.example.com/shared.bin".into(),
            "shared.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        sibling.status = DownloadStatus::Completed;
        engine.downloads.write().insert(sibling.id.clone(), sibling);
        claimed_shared.cancel_tok.store(true, Ordering::Release);
        let sup_reg = engine.register_worker_task(&claimed_shared.dl_id);
        let sup_guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            claimed_shared.dl_id.clone(),
            sup_reg.run_id,
            sup_reg.exit_guard,
        );
        assert!(!engine.finalize_moved_browser_stream(
            &claimed_shared.dl_id,
            claimed_shared.run_id,
            &claimed_shared.cancel_tok,
            &claimed_shared.save_dir,
            "shared.bin",
            &final_shared,
            11,
        ));
        assert_eq!(
            fs::read(&final_shared).unwrap(),
            b"sibling-doc",
            "cancelled worker must NOT delete final_dest owned by another download"
        );
        drop(sup_guard);
        drop(claimed_shared);

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn browser_stream_shutdown_after_post_extract_preserves_completed_extracted_dir_and_strips_headers()
     {
        use std::io::{Cursor, Write};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = true;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let meta = test_meta(dl_dir.clone());

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("browser_payload.txt", opts).unwrap();
            zw.write_all(b"browser-extracted-data").unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();
        let zip_len = zip_bytes.len() as u64;

        let mut hdrs = HashMap::new();
        hdrs.insert("Cookie".into(), "session=super-secret".into());
        hdrs.insert("Authorization".into(), "Bearer secret-jwt".into());
        hdrs.insert("Referer".into(), "https://cdn.example.com/dl".into());

        engine.handle_browser_stream_started(
            &meta,
            "guid-sd-post-extract".into(),
            "https://cdn.example.com/archive.zip".into(),
            "archive.zip".into(),
            zip_len,
            hdrs,
            "example".into(),
            "direct".into(),
        );
        let staged_zip = stage_dir.join("archive.part");
        fs::write(&staged_zip, &zip_bytes).unwrap();
        let claimed = engine
            .claim_browser_stream_finish(
                "guid-sd-post-extract",
                staged_zip.clone(),
                "archive.zip".into(),
                zip_len,
            )
            .expect("should claim live browser stream");
        let final_zip = dl_dir.join("archive.zip");
        fs::rename(&staged_zip, &final_zip).unwrap();

        assert!(
            engine.finalize_moved_browser_stream(
                &claimed.dl_id,
                claimed.run_id,
                &claimed.cancel_tok,
                &claimed.save_dir,
                "archive.zip",
                &final_zip,
                zip_len,
            ),
            "normal pre-shutdown move should proceed to maybe_extract_completed"
        );

        let mut extract_outcome = engine
            .maybe_extract_completed(
                &claimed.dl_id,
                claimed.run_id,
                &final_zip,
                &claimed.cancel_tok,
            )
            .await
            .expect("maybe_extract_completed must succeed");
        let expected_ext_dir = extract_outcome.extracted_dir.clone();
        assert!(!expected_ext_dir.is_empty());
        assert!(!(engine.extracting_set_count() == 0));

        // Simulate `AetherEngine::shutdown()` firing right after extraction returns:
        // sets BOTH `shutting_down` AND `cancel_tok`.
        engine.shutting_down.store(true, Ordering::Release);
        claimed.cancel_tok.store(true, Ordering::Release);

        let decision = engine.finalize_post_extract_step(
            &claimed.dl_id,
            claimed.run_id,
            &claimed.cancel_tok,
            &mut extract_outcome,
        );
        assert!(matches!(decision, PostExtractDecision::DoneSilent));
        assert!(
            (engine.extracting_set_count() == 0),
            "extracting_sets must be released on post-extract shutdown"
        );

        let mem = engine.downloads.read().get(&claimed.dl_id).unwrap().clone();
        assert_eq!(mem.status, DownloadStatus::Completed);
        assert!(mem.completed_at.is_some());
        assert_eq!(mem.extracted_dir, expected_ext_dir);
        assert!(!mem.extra_headers.contains_key("Cookie"));
        assert!(!mem.extra_headers.contains_key("Authorization"));
        assert_eq!(
            mem.extra_headers.get("Referer").map(String::as_str),
            Some("https://cdn.example.com/dl")
        );

        let db_row = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == claimed.dl_id)
            .unwrap();
        assert_eq!(db_row.status, DownloadStatus::Completed);
        assert!(db_row.completed_at.is_some());
        assert_eq!(db_row.extracted_dir, expected_ext_dir);
        assert!(!db_row.extra_headers.contains_key("Cookie"));
        assert!(!db_row.extra_headers.contains_key("Authorization"));

        drop(claimed);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn browser_stream_shutdown_paths_persist_paused_never_failed_or_stuck_downloading() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let meta = test_meta(dl_dir.clone());
        let mut events_rx = engine.subscribe();

        // 1. `handle_browser_stream_failed` during shutdown -> Paused in memory & SQLite,
        //    worker tokens cleaned, and NO DownloadsUpdated emitted.
        engine.handle_browser_stream_started(
            &meta,
            "guid-sd-fail".into(),
            "https://cdn.example.com/sd_fail.bin".into(),
            "sd_fail.bin".into(),
            1024,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let dl_fail = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-sd-fail")
            .unwrap();
        while events_rx.try_recv().is_ok() {}

        engine.shutting_down.store(true, Ordering::Release);
        engine.handle_browser_stream_failed("guid-sd-fail", "Chromium killed during shutdown");
        {
            let map = engine.downloads.read();
            let it = map.get(&dl_fail).unwrap();
            assert_eq!(it.status, DownloadStatus::Paused);
            assert_eq!(it.speed_bps, 0.0);
            assert_eq!(it.eta_seconds, 0);
            assert_eq!(it.error, "Browser capture interrupted by shutdown.");
        }
        let db_fail = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_fail)
            .unwrap();
        assert_eq!(db_fail.status, DownloadStatus::Paused);
        assert_eq!(db_fail.error, "Browser capture interrupted by shutdown.");
        assert!(!engine.has_active_worker(&dl_fail));
        assert!(
            events_rx.try_recv().is_err(),
            "handle_browser_stream_failed during shutdown must suppress DownloadsUpdated"
        );

        // 2. `claim_browser_stream_finish` during shutdown -> returns None, unlinks staging,
        //    cleans worker tokens, and transitions item to Paused in memory & SQLite.
        engine.shutting_down.store(false, Ordering::Release);
        engine.handle_browser_stream_started(
            &meta,
            "guid-sd-claim".into(),
            "https://cdn.example.com/sd_claim.bin".into(),
            "sd_claim.bin".into(),
            512,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let dl_claim = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-sd-claim")
            .unwrap();
        let staged_claim = stage_dir.join("sd_claim.part");
        fs::write(&staged_claim, b"partial-staged").unwrap();

        engine.shutting_down.store(true, Ordering::Release);
        let claim_res = engine.claim_browser_stream_finish(
            "guid-sd-claim",
            staged_claim.clone(),
            "sd_claim.bin".into(),
            512,
        );
        assert!(claim_res.is_none());
        assert!(
            fs::symlink_metadata(&staged_claim).is_err(),
            "staging_path must be unlinked on shutdown in claim_browser_stream_finish"
        );
        {
            let map = engine.downloads.read();
            let it = map.get(&dl_claim).unwrap();
            assert_eq!(it.status, DownloadStatus::Paused);
            assert_eq!(it.speed_bps, 0.0);
            assert_eq!(it.eta_seconds, 0);
        }
        let db_claim = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_claim)
            .unwrap();
        assert_eq!(db_claim.status, DownloadStatus::Paused);
        assert!(!engine.has_active_worker(&dl_claim));

        // 3. `finish_claimed_browser_stream` pre-move guard during shutdown -> Paused in memory & SQLite.
        engine.shutting_down.store(false, Ordering::Release);
        engine.handle_browser_stream_started(
            &meta,
            "guid-sd-premove".into(),
            "https://cdn.example.com/sd_premove.bin".into(),
            "sd_premove.bin".into(),
            256,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_pre = stage_dir.join("sd_premove.part");
        fs::write(&staged_pre, b"premove-data").unwrap();
        let claimed_pre = engine
            .claim_browser_stream_finish(
                "guid-sd-premove",
                staged_pre.clone(),
                "sd_premove.bin".into(),
                256,
            )
            .expect("should claim live browser stream");
        let dl_pre = claimed_pre.dl_id.clone();

        engine.shutting_down.store(true, Ordering::Release);
        claimed_pre.cancel_tok.store(true, Ordering::Release);
        engine.finish_claimed_browser_stream(claimed_pre).await;
        assert!(fs::symlink_metadata(&staged_pre).is_err());
        assert_eq!(
            engine.downloads.read().get(&dl_pre).unwrap().status,
            DownloadStatus::Paused
        );
        assert_eq!(
            engine
                .db
                .load_downloads()
                .unwrap()
                .into_iter()
                .find(|d| d.id == dl_pre)
                .unwrap()
                .status,
            DownloadStatus::Paused
        );

        // 4. `finish_claimed_browser_stream` move-error during shutdown (both cancel_tok=false
        //    and cancel_tok=true races!) -> Paused in memory & SQLite, never Failed or Downloading.
        for (idx, set_cancel_tok) in [false, true].into_iter().enumerate() {
            engine.shutting_down.store(false, Ordering::Release);
            let guid = format!("guid-sd-move-err-{idx}");
            let fname = format!("sd_move_err_{idx}.bin");
            let err_save_dir = dl_dir.join(format!("move_err_subdir_{idx}"));
            let err_meta = test_meta(err_save_dir.clone());
            engine.handle_browser_stream_started(
                &err_meta,
                guid.clone(),
                format!("https://cdn.example.com/{fname}"),
                fname.clone(),
                128,
                HashMap::new(),
                "example".into(),
                "direct".into(),
            );
            let missing_stage = stage_dir.join(format!("missing_{idx}.part"));
            let claimed_err = engine
                .claim_browser_stream_finish(&guid, missing_stage, fname, 128)
                .expect("should claim stream before move error");
            let dl_err = claimed_err.dl_id.clone();
            let cancel_clone = Arc::clone(&claimed_err.cancel_tok);

            // Hold `downloads.write()` on a dedicated OS thread so `finish_claimed_browser_stream`
            // passes the pre-move guard (seeing `shutting_down == false`), creates `err_save_dir`,
            // and pauses at `self.downloads.read()`. Poll deterministically until `err_save_dir`
            // exists on disk before flipping `shutting_down = true` and releasing the lock so the
            // move-error handler always executes under shutdown without flaky fixed sleeps!
            let (locked_tx, locked_rx) = std::sync::mpsc::channel();
            let eng_hold = Arc::clone(&engine);
            let dir_hold = err_save_dir.clone();
            let holder = std::thread::spawn(move || {
                let guard = eng_hold.downloads.write();
                locked_tx.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !dir_hold.is_dir() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(2));
                }
                eng_hold.shutting_down.store(true, Ordering::Release);
                if set_cancel_tok {
                    cancel_clone.store(true, Ordering::Release);
                }
                drop(guard);
            });
            locked_rx.recv().unwrap();
            engine.finish_claimed_browser_stream(claimed_err).await;
            holder.join().unwrap();

            assert!(
                err_save_dir.is_dir(),
                "test must have passed the pre-move guard into the move-error branch"
            );
            assert_eq!(
                engine.downloads.read().get(&dl_err).unwrap().status,
                DownloadStatus::Paused,
                "move-error during shutdown (cancel_tok={set_cancel_tok}) must mark Paused in memory"
            );
            assert_eq!(
                engine
                    .db
                    .load_downloads()
                    .unwrap()
                    .into_iter()
                    .find(|d| d.id == dl_err)
                    .unwrap()
                    .status,
                DownloadStatus::Paused,
                "move-error during shutdown (cancel_tok={set_cancel_tok}) must mark Paused in SQLite"
            );
        }

        // 5. `CaptureEvent::Cancelled` during shutdown -> drains to Paused and suppresses CaptureUpdated.
        engine.shutting_down.store(false, Ordering::Release);
        let (tx_sd, rx_sd) = mpsc::unbounded_channel();
        engine.spawn_capture_event_bridge(rx_sd, test_meta(dl_dir.clone()));
        tx_sd
            .send(CaptureEvent::BrowserStreamStarted {
                guid: "guid-sd-cancel-evt".into(),
                url: "https://cdn.example.com/sd_cancel_evt.bin".into(),
                filename: "sd_cancel_evt.bin".into(),
                total_bytes: 64,
                headers: HashMap::new(),
                host_key: "example".into(),
                route_id: "direct".into(),
            })
            .unwrap();
        assert!(
            wait_cond(Duration::from_secs(3), || {
                engine.coord.lock().has_browser_stream("guid-sd-cancel-evt")
            })
            .await
        );
        let dl_cancel_evt = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-sd-cancel-evt")
            .unwrap();
        while events_rx.try_recv().is_ok() {}

        engine.shutting_down.store(true, Ordering::Release);
        tx_sd.send(CaptureEvent::Cancelled).unwrap();
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().has_any_browser_stream()
                    && engine
                        .downloads
                        .read()
                        .get(&dl_cancel_evt)
                        .map(|d| d.status == DownloadStatus::Paused)
                        .unwrap_or(false)
            })
            .await,
            "CaptureEvent::Cancelled during shutdown must transition browser stream to Paused"
        );
        assert_eq!(
            engine
                .db
                .load_downloads()
                .unwrap()
                .into_iter()
                .find(|d| d.id == dl_cancel_evt)
                .unwrap()
                .status,
            DownloadStatus::Paused
        );
        assert!(
            events_rx.try_recv().is_err(),
            "CaptureEvent::Cancelled during shutdown must suppress CaptureUpdated & DownloadsUpdated"
        );

        engine.shutting_down.store(false, Ordering::Release);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn capture_shutdown_guards_stream_started_progress_cancel_and_clear_session() {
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
        let mut ev_rx = engine.subscribe();

        // 1. `handle_browser_stream_started` during shutdown is a strict no-op (no download row,
        //    no browser_stream_ids/worker tokens, no DownloadsUpdated).
        engine.shutting_down.store(true, Ordering::Release);
        engine.handle_browser_stream_started(
            &test_meta(dl_dir.clone()),
            "guid-started-sd".into(),
            "https://cdn.example.com/late.bin".into(),
            "late.bin".into(),
            2048,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        assert!(engine.downloads.read().is_empty());
        assert!(engine.db.load_downloads().unwrap().is_empty());
        assert!(!engine.coord.lock().has_any_browser_stream());
        assert!((engine.active_worker_count() == 0));
        assert!(
            ev_rx.try_recv().is_err(),
            "handle_browser_stream_started during shutdown must not emit DownloadsUpdated"
        );

        // 2. `handle_browser_stream_progress` during shutdown must neither mutate nor emit.
        engine.shutting_down.store(false, Ordering::Release);
        engine.handle_browser_stream_started(
            &test_meta(dl_dir.clone()),
            "guid-prog-sd".into(),
            "https://cdn.example.com/prog.bin".into(),
            "prog.bin".into(),
            4096,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let prog_dl_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-prog-sd")
            .unwrap();
        while ev_rx.try_recv().is_ok() {}

        engine.shutting_down.store(true, Ordering::Release);
        engine.handle_browser_stream_progress("guid-prog-sd", 1024, 4096, 512.0);
        {
            let map = engine.downloads.read();
            let it = map.get(&prog_dl_id).unwrap();
            assert_eq!(it.downloaded_bytes, 0);
            assert_eq!(it.speed_bps, 0.0);
        }
        assert!(
            ev_rx.try_recv().is_err(),
            "handle_browser_stream_progress during shutdown must not emit DownloadsUpdated"
        );

        // 3. `capture_cancel` during shutdown transitions active browser streams to `Paused`
        //    (never `Failed`) and suppresses both `CaptureUpdated` and `DownloadsUpdated`.
        let _ = engine.capture_cancel().await;
        {
            let map = engine.downloads.read();
            let it = map.get(&prog_dl_id).unwrap();
            assert_eq!(it.status, DownloadStatus::Paused);
            assert_eq!(it.error, "Browser capture interrupted by shutdown.");
        }
        let db_prog = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == prog_dl_id)
            .unwrap();
        assert_eq!(db_prog.status, DownloadStatus::Paused);
        assert!(
            ev_rx.try_recv().is_err(),
            "capture_cancel during shutdown must suppress CaptureUpdated & DownloadsUpdated"
        );

        // 4. `capture_clear_session` during shutdown also transitions active browser streams to
        //    `Paused` and suppresses `CaptureUpdated` & `DownloadsUpdated`.
        engine.shutting_down.store(false, Ordering::Release);
        engine.handle_browser_stream_started(
            &test_meta(dl_dir.clone()),
            "guid-clear-sd".into(),
            "https://cdn.example.com/clear.bin".into(),
            "clear.bin".into(),
            4096,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let clear_dl_id = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-clear-sd")
            .unwrap();
        while ev_rx.try_recv().is_ok() {}

        engine.shutting_down.store(true, Ordering::Release);
        engine.capture_clear_session().await.unwrap();
        {
            let map = engine.downloads.read();
            let it = map.get(&clear_dl_id).unwrap();
            assert_eq!(it.status, DownloadStatus::Paused);
            assert_eq!(it.error, "Browser capture interrupted by shutdown.");
        }
        let db_clear = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == clear_dl_id)
            .unwrap();
        assert_eq!(db_clear.status, DownloadStatus::Paused);
        assert!(
            ev_rx.try_recv().is_err(),
            "capture_clear_session during shutdown must suppress CaptureUpdated & DownloadsUpdated"
        );

        engine.shutting_down.store(false, Ordering::Release);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn preintercept_replace_respects_live_status_active_tasks_and_resets_stale_metadata() {
        use aether_core::models::ChunkState;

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

        // Bind & immediately drop a loopback listener so spawned pre-intercept workers fail locally.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let dead_url = |name: &str| format!("http://127.0.0.1:{closed_port}/{name}");

        // 1. Live/protected statuses (`Completed`, `Extracting`, `Downloading`, `Seeding`) MUST
        //    NEVER be hijacked by `replace_download_id`; a brand-new item must be created instead.
        for (status, fname) in [
            (DownloadStatus::Completed, "done.zip"),
            (DownloadStatus::Extracting, "extracting.zip"),
            (DownloadStatus::Downloading, "live.zip"),
            (DownloadStatus::Seeding, "seed.iso"),
        ] {
            let mut item = DownloadItem::new(
                format!("https://host.example/{fname}"),
                fname.into(),
                dl_dir.to_string_lossy().into_owned(),
            );
            item.status = status;
            item.downloaded_bytes = 4096;
            item.total_bytes = 4096;
            item.sha256 = "deadbeef".into();
            item.extracted_dir = dl_dir.join("out").to_string_lossy().into_owned();
            item.completed_at = if status == DownloadStatus::Completed {
                Some(1234.0)
            } else {
                None
            };
            let orig_id = item.id.clone();
            engine.db.upsert_download(&item, true).unwrap();
            engine.downloads.write().insert(orig_id.clone(), item);

            let mut meta = test_meta(dl_dir.clone());
            meta.replace_download_id = Some(orig_id.clone());
            let before_count = engine.downloads.read().len();

            let (vtx, vrx) = oneshot::channel();
            let _ = engine
                .handle_preintercept_download(
                    &meta,
                    dead_url(fname),
                    fname.into(),
                    String::new(),
                    String::new(),
                    String::new(),
                    HashMap::new(),
                    "example".into(),
                    "direct".into(),
                    Some(vtx),
                )
                .await;
            let _ = tokio::time::timeout(Duration::from_secs(5), vrx)
                .await
                .expect("worker must settle verdict");
            assert!(
                wait_cond(Duration::from_secs(3), || {
                    !engine.coord.lock().is_any_active_task_registered()
                })
                .await
            );

            assert_eq!(
                engine.downloads.read().len(),
                before_count + 1,
                "replace_download_id on {status:?} item must create a brand-new item instead of hijacking"
            );
            {
                let map = engine.downloads.read();
                let untouched = map.get(&orig_id).unwrap();
                assert_eq!(untouched.status, status);
                assert_eq!(untouched.filename, fname);
                assert_eq!(untouched.downloaded_bytes, 4096);
                assert_eq!(untouched.sha256, "deadbeef");
                assert!(untouched.resolved_url.is_empty());
            }
            let db_untouched = engine
                .db
                .load_downloads()
                .unwrap()
                .into_iter()
                .find(|d| d.id == orig_id)
                .unwrap();
            assert_eq!(db_untouched.status, status);
            assert_eq!(db_untouched.filename, fname);
            assert_eq!(db_untouched.sha256, "deadbeef");
        }

        // 2. A `Paused` item that STILL has a live `active_tasks` entry MUST NOT be hijacked.
        let mut busy_item = DownloadItem::new(
            "https://host.example/busy.zip".into(),
            "busy.zip".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        busy_item.status = DownloadStatus::Paused;
        busy_item.downloaded_bytes = 512;
        let busy_id = busy_item.id.clone();
        engine.db.upsert_download(&busy_item, true).unwrap();
        engine.downloads.write().insert(busy_id.clone(), busy_item);
        let (aux_run_id, _aux_pt, _aux_ct, _aux_cn, aux_exit_guard) =
            engine.register_auxiliary_task(&busy_id);
        let aux_guard = ActiveTaskGuard::auxiliary(
            Arc::clone(&engine),
            busy_id.clone(),
            aux_run_id,
            aux_exit_guard,
        );

        let before_busy = engine.downloads.read().len();
        let mut meta_busy = test_meta(dl_dir.clone());
        meta_busy.replace_download_id = Some(busy_id.clone());
        let (vtx_b, vrx_b) = oneshot::channel();
        let _ = engine
            .handle_preintercept_download(
                &meta_busy,
                dead_url("busy.zip"),
                "busy.zip".into(),
                String::new(),
                String::new(),
                String::new(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(vtx_b),
            )
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(5), vrx_b)
            .await
            .expect("fallback worker for busy item must settle verdict");
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().has_other_active_tasks(&busy_id)
            })
            .await
        );
        assert_eq!(
            engine.downloads.read().len(),
            before_busy + 1,
            "Paused item with live active_tasks must not be hijacked"
        );
        assert_eq!(
            engine.downloads.read().get(&busy_id).unwrap().status,
            DownloadStatus::Paused
        );
        assert_eq!(
            engine
                .downloads
                .read()
                .get(&busy_id)
                .unwrap()
                .downloaded_bytes,
            512
        );
        drop(aux_guard);

        // 3. Replacing a `Failed` `webkit` item in place MUST reset all stale transfer & completion
        //    metadata and clear `downloaded_ready_ids`.
        let mut wk_item = DownloadItem::new(
            "https://host.example/stream.bin".into(),
            "stream.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        wk_item.engine = "webkit".into();
        wk_item.status = DownloadStatus::Failed;
        wk_item.downloaded_bytes = 2048;
        wk_item.total_bytes = 4096;
        wk_item.chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 4095,
            current: 2048,
        }];
        wk_item.etag = "\"wk-etag\"".into();
        wk_item.last_modified = "Mon, 01 Jan 2026 00:00:00 GMT".into();
        wk_item.supports_range = true;
        wk_item.completed_at = Some(999.0);
        wk_item.sha256 = "stale_sha".into();
        wk_item.extracted_dir = dl_dir.join("stale_ext").to_string_lossy().into_owned();
        let wk_id = wk_item.id.clone();
        engine.db.upsert_download(&wk_item, true).unwrap();
        engine.downloads.write().insert(wk_id.clone(), wk_item);
        engine.coord.lock().set_downloaded_ready(&wk_id, true);

        let before_wk = engine.downloads.read().len();
        let mut meta_wk = test_meta(dl_dir.clone());
        meta_wk.replace_download_id = Some(wk_id.clone());
        let (vtx_wk, vrx_wk) = oneshot::channel();
        let wk_res = engine
            .handle_preintercept_download(
                &meta_wk,
                dead_url("stream.bin"),
                "stream.bin".into(),
                String::new(),
                String::new(),
                String::new(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(vtx_wk),
            )
            .await;
        assert_eq!(wk_res.as_deref(), Some(wk_id.as_str()));
        let _ = tokio::time::timeout(Duration::from_secs(5), vrx_wk)
            .await
            .expect("replaced webkit worker must settle verdict");
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await
        );
        assert_eq!(
            engine.downloads.read().len(),
            before_wk,
            "Failed webkit item without live tasks should be replaced in place"
        );
        assert!(!engine.coord.lock().is_downloaded_ready(&wk_id));
        {
            let map = engine.downloads.read();
            let it = map.get(&wk_id).unwrap();
            assert_eq!(it.engine, "http");
            assert_eq!(it.quality_label, "Captured");
            assert_eq!(it.downloaded_bytes, 0);
            assert_eq!(it.total_bytes, 0);
            assert!(it.chunks.is_empty());
            assert!(it.etag.is_empty());
            assert!(it.last_modified.is_empty());
            assert!(!it.supports_range);
            assert!(it.completed_at.is_none());
            assert!(it.sha256.is_empty());
            assert!(it.extracted_dir.is_empty());
        }
        let db_wk = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == wk_id)
            .unwrap();
        assert_eq!(db_wk.engine, "http");
        assert_eq!(db_wk.downloaded_bytes, 0);
        assert_eq!(db_wk.total_bytes, 0);
        assert!(db_wk.chunks.is_empty());
        assert!(db_wk.etag.is_empty());
        assert!(db_wk.sha256.is_empty());
        assert!(db_wk.completed_at.is_none());

        // 4. Replacing a `Paused` `http` item with a DIFFERENT filename MUST also reset transfer
        //    and completion metadata.
        let mut rename_item = DownloadItem::new(
            "https://host.example/old_name.bin".into(),
            "old_name.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        rename_item.engine = "http".into();
        rename_item.status = DownloadStatus::Paused;
        rename_item.downloaded_bytes = 1024;
        rename_item.total_bytes = 4096;
        rename_item.chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 4095,
            current: 1024,
        }];
        rename_item.etag = "\"old-etag\"".into();
        rename_item.last_modified = "Tue, 02 Jan 2026 00:00:00 GMT".into();
        rename_item.supports_range = true;
        rename_item.sha256 = "old_sha".into();
        let rename_id = rename_item.id.clone();
        engine.db.upsert_download(&rename_item, true).unwrap();
        engine
            .downloads
            .write()
            .insert(rename_id.clone(), rename_item);
        engine.coord.lock().set_downloaded_ready(&rename_id, true);

        let before_rn = engine.downloads.read().len();
        let mut meta_rn = test_meta(dl_dir.clone());
        meta_rn.replace_download_id = Some(rename_id.clone());
        let (vtx_rn, vrx_rn) = oneshot::channel();
        let rn_res = engine
            .handle_preintercept_download(
                &meta_rn,
                dead_url("new_name.bin"),
                "new_name.bin".into(),
                String::new(),
                String::new(),
                String::new(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(vtx_rn),
            )
            .await;
        assert_eq!(rn_res.as_deref(), Some(rename_id.as_str()));
        let _ = tokio::time::timeout(Duration::from_secs(5), vrx_rn)
            .await
            .expect("renamed http worker must settle verdict");
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await
        );
        assert_eq!(engine.downloads.read().len(), before_rn);
        assert!(!engine.coord.lock().is_downloaded_ready(&rename_id));
        {
            let map = engine.downloads.read();
            let it = map.get(&rename_id).unwrap();
            assert_eq!(it.filename, "new_name.bin");
            assert_eq!(it.downloaded_bytes, 0);
            assert_eq!(it.total_bytes, 0);
            assert!(it.chunks.is_empty());
            assert!(it.etag.is_empty());
            assert!(it.last_modified.is_empty());
            assert!(!it.supports_range);
            assert!(it.sha256.is_empty());
            assert!(it.extracted_dir.is_empty());
            assert!(it.completed_at.is_none());
        }

        // 5. Replacing a `Paused` `http` item with the SAME filename preserves HTTP resume state
        //    (`downloaded_bytes`, `total_bytes`, `chunks`, `etag`, `last_modified`, `supports_range`)
        //    while still clearing completion fields & `downloaded_ready_ids`.
        let mut same_item = DownloadItem::new(
            "https://host.example/resume_same.bin".into(),
            "resume_same.bin".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        same_item.engine = "http".into();
        same_item.status = DownloadStatus::Paused;
        same_item.downloaded_bytes = 1024;
        same_item.total_bytes = 4096;
        same_item.chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 4095,
            current: 1024,
        }];
        same_item.etag = "\"keep-etag\"".into();
        same_item.last_modified = "Wed, 03 Jan 2026 00:00:00 GMT".into();
        same_item.supports_range = true;
        same_item.completed_at = Some(777.0);
        same_item.sha256 = "stale_same_sha".into();
        same_item.extracted_dir = dl_dir.join("stale_same_ext").to_string_lossy().into_owned();
        let same_id = same_item.id.clone();
        engine.db.upsert_download(&same_item, true).unwrap();
        engine.downloads.write().insert(same_id.clone(), same_item);
        engine.coord.lock().set_downloaded_ready(&same_id, true);

        let before_same = engine.downloads.read().len();
        let mut meta_same = test_meta(dl_dir.clone());
        meta_same.replace_download_id = Some(same_id.clone());
        let (vtx_same, vrx_same) = oneshot::channel();
        let same_res = engine
            .handle_preintercept_download(
                &meta_same,
                dead_url("resume_same.bin"),
                "resume_same.bin".into(),
                String::new(),
                String::new(),
                String::new(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(vtx_same),
            )
            .await;
        assert_eq!(same_res.as_deref(), Some(same_id.as_str()));
        let _ = tokio::time::timeout(Duration::from_secs(5), vrx_same)
            .await
            .expect("same-filename http worker must settle verdict");
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await
        );
        assert_eq!(engine.downloads.read().len(), before_same);
        assert!(!engine.coord.lock().is_downloaded_ready(&same_id));
        {
            let map = engine.downloads.read();
            let it = map.get(&same_id).unwrap();
            assert_eq!(it.filename, "resume_same.bin");
            assert_eq!(it.downloaded_bytes, 1024);
            assert_eq!(it.total_bytes, 4096);
            assert_eq!(it.chunks.len(), 1);
            assert_eq!(it.etag, "\"keep-etag\"");
            assert_eq!(it.last_modified, "Wed, 03 Jan 2026 00:00:00 GMT");
            assert!(it.supports_range);
            assert!(it.completed_at.is_none());
            assert!(it.sha256.is_empty());
            assert!(it.extracted_dir.is_empty());
        }

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn preintercept_replace_cleans_torrent_and_non_http_metadata_and_retry_reuses_card() {
        use aether_core::models::{ChunkState, new_short_id};
        use aether_resolvers::bencode::torrents_store_dir;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        struct RemoveFileOnDrop(PathBuf);
        impl Drop for RemoveFileOnDrop {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether_p19.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.chunks_per_download = 1;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let dead_url = |name: &str| format!("http://127.0.0.1:{closed_port}/{name}");

        // 1. Replacing a `Failed` `torrent`/`ytdlp`-polluted item cleans up its orphan cached
        //    `torrent-file://`, clears `torrent_gid` & `item_passwords`, resets all non-HTTP UI
        //    metadata, and returns `Some(dl_id)`.
        let orphan_torrent = torrents_store_dir().join(format!(
            "test_preintercept_orphan_{}.torrent",
            new_short_id()
        ));
        fs::write(&orphan_torrent, b"d4:infod4:name4:teste").unwrap();
        let _orphan_cleanup = RemoveFileOnDrop(orphan_torrent.clone());
        assert!(orphan_torrent.exists());

        let mut stale = DownloadItem::new(
            "https://host.example/bundle.mkv".into(),
            "bundle.mkv".into(),
            dl_dir.to_string_lossy().into_owned(),
        );
        stale.engine = "torrent".into();
        stale.status = DownloadStatus::Failed;
        stale.torrent_gid = "stale-gid-deadbeef".into();
        stale.resolved_url = format!("torrent-file://{}", orphan_torrent.to_string_lossy());
        stale.downloaded_bytes = 4096;
        stale.total_bytes = 8192;
        stale.chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 8191,
            current: 4096,
        }];
        stale.uploaded_bytes = 12_345;
        stale.seeding_elapsed_secs = 98.5;
        stale.share_ratio = 1.5;
        stale.seeders = 17;
        stale.peers = 42;
        stale.upload_bps = 3210.0;
        stale.is_live = true;
        stale.live_from_start = true;
        stale.bitrate_kbps = 320;
        stale.password_protected = true;
        stale.format_id = "251".into();
        stale.container = "mkv".into();
        stale.codec = "av1".into();
        stale.ydl_format_spec = "bestvideo+bestaudio".into();
        let stale_id = stale.id.clone();
        engine.db.upsert_download(&stale, true).unwrap();
        engine.downloads.write().insert(stale_id.clone(), stale);
        engine
            .coord
            .lock()
            .set_item_password(&stale_id, "top-secret".into());
        engine.coord.lock().set_downloaded_ready(&stale_id, true);

        let mut meta_rep = test_meta(dl_dir.clone());
        meta_rep.replace_download_id = Some(stale_id.clone());
        let (vtx_rep, vrx_rep) = oneshot::channel();
        let returned_id = engine
            .handle_preintercept_download(
                &meta_rep,
                dead_url("bundle.mkv"),
                "bundle.mkv".into(),
                String::new(),
                String::new(),
                String::new(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(vtx_rep),
            )
            .await;
        assert_eq!(returned_id.as_deref(), Some(stale_id.as_str()));

        let _ = tokio::time::timeout(Duration::from_secs(5), vrx_rep)
            .await
            .expect("replaced item worker must settle verdict");
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await
        );
        assert!(
            !orphan_torrent.exists(),
            "in-place replacement must clean up orphaned torrent-file:// cache entry"
        );
        assert!(
            !engine.coord.lock().item_password(&stale_id).is_some(),
            "in-place replacement must clear stale item_passwords entry"
        );
        assert!(!engine.coord.lock().is_downloaded_ready(&stale_id));
        {
            let map = engine.downloads.read();
            let it = map.get(&stale_id).unwrap();
            assert_eq!(it.engine, "http");
            assert_eq!(it.quality_label, "Captured");
            assert!(it.torrent_gid.is_empty());
            assert_eq!(it.uploaded_bytes, 0);
            assert_eq!(it.seeding_elapsed_secs, 0.0);
            assert_eq!(it.share_ratio, 0.0);
            assert_eq!(it.seeders, 0);
            assert_eq!(it.peers, 0);
            assert_eq!(it.upload_bps, 0.0);
            assert!(!it.is_live);
            assert!(!it.live_from_start);
            assert_eq!(it.bitrate_kbps, 0);
            assert!(!it.password_protected);
            assert_eq!(it.format_id, "best");
            assert_eq!(it.container, "auto");
            assert_eq!(it.codec, "auto");
            assert!(it.ydl_format_spec.is_empty());
            assert_eq!(it.downloaded_bytes, 0);
            assert_eq!(it.total_bytes, 0);
            assert!(it.chunks.is_empty());
        }
        let db_stale = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == stale_id)
            .unwrap();
        assert_eq!(db_stale.engine, "http");
        assert!(db_stale.torrent_gid.is_empty());
        assert_eq!(db_stale.uploaded_bytes, 0);
        assert!(!db_stale.is_live);
        assert!(!db_stale.live_from_start);
        assert_eq!(db_stale.bitrate_kbps, 0);
        assert!(!db_stale.password_protected);
        assert_eq!(db_stale.format_id, "best");
        assert_eq!(db_stale.container, "auto");
        assert_eq!(db_stale.codec, "auto");
        assert!(db_stale.ydl_format_spec.is_empty());

        // 2. Capture bridge with `meta.replace_download_id == None`:
        //    Initial `PreInterceptDownload` fails -> subsequent `PreInterceptRetry` (and multi-
        //    attempt `PreInterceptDownload`) replaces the failed card in place without creating
        //    an orphaned card or colliding on `(1)`!
        let ok_payload = b"preintercept-retry-ok-bytes";
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_port = ok_listener.local_addr().unwrap().port();
        let ok_server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = ok_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let is_head = buf[..n].starts_with(b"HEAD ");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        ok_payload.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    if !is_head {
                        let _ = sock.write_all(ok_payload).await;
                    }
                    let _ = sock.flush().await;
                });
            }
        });

        let retry_dir = dir.path().join("retry_downloads");
        fs::create_dir_all(&retry_dir).unwrap();
        let mut bridge_meta = test_meta(retry_dir.clone());
        bridge_meta.orig_url = format!("http://127.0.0.1:{ok_port}/slot_file.bin");
        bridge_meta.replace_download_id = None;

        let count_before_bridge = engine.downloads.read().len();
        let (tx, rx) = mpsc::unbounded_channel();
        engine.spawn_capture_event_bridge(rx, bridge_meta);

        // Attempt 1: fails against closed port -> creates 1 failed card named `slot_file.bin`
        let (vtx1, vrx1) = oneshot::channel();
        tx.send(CaptureEvent::PreInterceptDownload {
            url: dead_url("slot_file.bin"),
            filename: "slot_file.bin".into(),
            referer: String::new(),
            user_agent: String::new(),
            cookie_header: String::new(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            verdict_tx: vtx1,
        })
        .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), vrx1)
            .await
            .expect("attempt 1 verdict must settle");
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await
        );
        assert_eq!(engine.downloads.read().len(), count_before_bridge + 1);
        let first_card_id = {
            let map = engine.downloads.read();
            let card = map
                .values()
                .find(|d| d.id != stale_id)
                .expect("attempt 1 card must exist");
            assert_eq!(card.status, DownloadStatus::Failed);
            assert_eq!(card.filename, "slot_file.bin");
            card.id.clone()
        };

        // Attempt 2: second `PreInterceptDownload` while card 1 is Failed -> also reuses card 1 in place
        let (vtx2, vrx2) = oneshot::channel();
        tx.send(CaptureEvent::PreInterceptDownload {
            url: dead_url("slot_file.bin"),
            filename: "slot_file.bin".into(),
            referer: String::new(),
            user_agent: String::new(),
            cookie_header: String::new(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            verdict_tx: vtx2,
        })
        .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), vrx2)
            .await
            .expect("attempt 2 verdict must settle");
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await
        );
        assert_eq!(
            engine.downloads.read().len(),
            count_before_bridge + 1,
            "second PreInterceptDownload after failure must replace card in place"
        );
        assert_eq!(
            engine
                .downloads
                .read()
                .get(&first_card_id)
                .unwrap()
                .filename,
            "slot_file.bin"
        );

        // Attempt 3: `PreInterceptRetry` succeeds -> replaces same card in place with no `(1)`!
        let (vtx3, vrx3) = oneshot::channel();
        tx.send(CaptureEvent::PreInterceptRetry {
            url: format!("http://127.0.0.1:{ok_port}/slot_file.bin"),
            filename: "slot_file.bin".into(),
            referer: String::new(),
            user_agent: String::new(),
            cookie_header: String::new(),
            headers: HashMap::new(),
            host_key: "example".into(),
            route_id: "direct".into(),
            verdict_tx: Some(vtx3),
        })
        .unwrap();
        let v3 = tokio::time::timeout(Duration::from_secs(5), vrx3)
            .await
            .expect("attempt 3 retry verdict must settle")
            .expect("retry verdict channel must not drop");
        assert_eq!(v3, aether_capture::PreInterceptVerdict::Claimed);

        assert!(
            wait_cond(Duration::from_secs(5), || {
                engine
                    .downloads
                    .read()
                    .get(&first_card_id)
                    .is_some_and(|d| d.status == DownloadStatus::Completed)
                    && !engine.coord.lock().is_any_active_task_registered()
            })
            .await,
            "PreInterceptRetry must complete on the original card; got: {:?}",
            engine.downloads.read().get(&first_card_id).map(|d| (
                d.status,
                d.error.clone(),
                d.filename.clone()
            ))
        );
        ok_server.abort();
        drop(tx);

        assert_eq!(
            engine.downloads.read().len(),
            count_before_bridge + 1,
            "PreInterceptRetry must not orphan the failed card or create a duplicate card"
        );
        {
            let map = engine.downloads.read();
            let card = map.get(&first_card_id).unwrap();
            assert_eq!(card.status, DownloadStatus::Completed);
            assert_eq!(
                card.filename, "slot_file.bin",
                "PreInterceptRetry must reuse filename without colliding on (1)"
            );
        }
        assert_eq!(
            fs::read(retry_dir.join("slot_file.bin")).unwrap(),
            ok_payload
        );
        assert!(
            !retry_dir.join("slot_file (1).bin").exists(),
            "must not create slot_file (1).bin on in-place retry"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn download_will_begin_handoff_probes_upgrades_range_binary_and_enforces_guards() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
                s.auto_extract = false;
            })
            .unwrap();

        let payload = Arc::new(vec![0x5Au8; 64 * 1024]);
        let saw_cookie = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv_payload = Arc::clone(&payload);
        let srv_cookie = Arc::clone(&saw_cookie);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let data = Arc::clone(&srv_payload);
                let ck_flag = Arc::clone(&srv_cookie);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut lines = req.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");
                    let mut range_hdr: Option<String> = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("cookie")
                                && v.contains("cf_clearance=handoff123")
                            {
                                ck_flag.store(true, Ordering::Release);
                            }
                            if k.eq_ignore_ascii_case("range") {
                                range_hdr = Some(v.trim().to_string());
                            }
                        }
                    }

                    match path {
                        "/range.bin" => {
                            let total = data.len();
                            if method.eq_ignore_ascii_case("HEAD") {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\nAccept-Ranges: bytes\r\nETag: \"h1\"\r\nConnection: close\r\n\r\n"
                                );
                                let _ = sock.write_all(hdr.as_bytes()).await;
                                return;
                            }
                            if let Some(ref rh) = range_hdr
                                && let Some(spec) = rh.strip_prefix("bytes=")
                                && let Some((s, e)) = spec.split_once('-')
                            {
                                let start: usize = s.parse().unwrap_or(0);
                                let end: usize = if e.is_empty() {
                                    total - 1
                                } else {
                                    e.parse().unwrap_or(total - 1).min(total - 1)
                                };
                                let slice = &data[start..=end];
                                let hdr = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{end}/{total}\r\nAccept-Ranges: bytes\r\nETag: \"h1\"\r\nConnection: close\r\n\r\n",
                                    slice.len()
                                );
                                let _ = sock.write_all(hdr.as_bytes()).await;
                                let _ = sock.write_all(slice).await;
                                return;
                            }
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\nAccept-Ranges: bytes\r\nETag: \"h1\"\r\nConnection: close\r\n\r\n"
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&data).await;
                        }
                        "/no_range.bin" => {
                            let body = b"no-range-payload";
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nAccept-Ranges: none\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            if !method.eq_ignore_ascii_case("HEAD") {
                                let _ = sock.write_all(body).await;
                            }
                        }
                        "/page.html" => {
                            let body = b"<html><body>Not a file</body></html>";
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            if !method.eq_ignore_ascii_case("HEAD") {
                                let _ = sock.write_all(body).await;
                            }
                        }
                        _ => {
                            let hdr = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(hdr.as_bytes()).await;
                        }
                    }
                });
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        let set_active_meta = |orig: &str| {
            *engine.capture_meta.lock() = Some(CaptureSessionMeta {
                orig_url: orig.into(),
                save_dir: dl_dir.clone(),
                replace_download_id: None,
                grabbed_id: None,
                route_id: "direct".into(),
                route_label: String::new(),
                unwrap_mode: false,
                skip_preintercept: false,
            });
        };
        let mk_info = |orig: &str, url: &str, fname: &str| PreInterceptInfo {
            guid: "guid-handoff".into(),
            session_seq: engine.capture.session_seq(),
            orig_url: orig.into(),
            url: url.into(),
            filename: fname.into(),
            referer: orig.into(),
            user_agent: "Mozilla/5.0 Chrome/136.0.0.0".into(),
            cookie_header: "cf_clearance=handoff123".into(),
            headers: HashMap::new(),
            host_key: String::new(),
            route_id: "direct".into(),
            premium_multi_chunk: false,
        };

        // 0. Single-connection host (e.g. 1fichier without premium_multi_chunk) MUST keep browser stream
        set_active_meta("https://1fichier.com/?abc123");
        assert!(
            !engine
                .handle_download_will_begin_handoff(mk_info(
                    "https://1fichier.com/?abc123",
                    "https://a-12.1fichier.com/c123",
                    "single.bin",
                ))
                .await,
            "single-connection host must skip native handoff and keep browser stream"
        );

        // 0b. Stale session_seq or mismatched/cleared capture_meta MUST abort handoff
        set_active_meta(&format!("{base}/page"));
        let mut stale_seq_info = mk_info(
            &format!("{base}/page"),
            &format!("{base}/range.bin"),
            "stale_seq.bin",
        );
        stale_seq_info.session_seq = engine.capture.session_seq().wrapping_add(99);
        assert!(
            !engine
                .handle_download_will_begin_handoff(stale_seq_info)
                .await,
            "mismatched session_seq must abort handoff"
        );
        set_active_meta("https://other-session.example/page");
        assert!(
            !engine
                .handle_download_will_begin_handoff(mk_info(
                    &format!("{base}/page"),
                    &format!("{base}/range.bin"),
                    "mismatched_meta.bin",
                ))
                .await,
            "superseded capture_meta.orig_url must abort handoff"
        );
        let _ = engine.capture_cancel().await;
        assert!(
            engine.capture_meta.lock().is_none(),
            "capture_cancel must clear capture_meta"
        );
        assert!(
            !engine
                .handle_download_will_begin_handoff(mk_info(
                    &format!("{base}/page"),
                    &format!("{base}/range.bin"),
                    "cleared_meta.bin",
                ))
                .await,
            "cleared capture_meta must abort handoff"
        );

        set_active_meta(&format!("{base}/page"));
        // 1. Non-Range, HTML, and 403 must return `false` (let Chromium keep single-stream)
        assert!(
            !engine
                .handle_download_will_begin_handoff(mk_info(
                    &format!("{base}/page"),
                    &format!("{base}/no_range.bin"),
                    "no_range.bin",
                ))
                .await
        );
        assert!(
            !engine
                .handle_download_will_begin_handoff(mk_info(
                    &format!("{base}/page"),
                    &format!("{base}/page.html"),
                    "page.html",
                ))
                .await
        );
        assert!(
            !engine
                .handle_download_will_begin_handoff(mk_info(
                    &format!("{base}/page"),
                    &format!("{base}/forbidden.bin"),
                    "forbidden.bin",
                ))
                .await
        );

        // 2. SSRF guard: remote orig_url probing loopback target MUST return `false`
        set_active_meta("https://untrusted.example/dl");
        assert!(
            !engine
                .handle_download_will_begin_handoff(mk_info(
                    "https://untrusted.example/dl",
                    &format!("{base}/range.bin"),
                    "ssrf.bin",
                ))
                .await
        );

        // 3. always_proxy with 0 healthy proxies on remote URL MUST return `false`
        set_active_meta("https://remote.example/dl");
        engine
            .update_settings(|s| s.proxy_mode = "always_proxy".into())
            .unwrap();
        assert!(
            !engine
                .handle_download_will_begin_handoff(mk_info(
                    "https://remote.example/dl",
                    "https://remote.example/file.bin",
                    "file.bin",
                ))
                .await
        );
        engine
            .update_settings(|s| s.proxy_mode = "off".into())
            .unwrap();
        assert!(engine.downloads.read().is_empty());

        // 4. Range-capable binary succeeds -> returns `true`, enqueues native HTTP, completes file!
        set_active_meta(&format!("{base}/page"));
        let handed_off = engine
            .handle_download_will_begin_handoff(mk_info(
                &format!("{base}/page"),
                &format!("{base}/range.bin"),
                "handoff_ok.bin",
            ))
            .await;
        assert!(
            handed_off,
            "range-capable binary must hand off to native HTTP engine"
        );
        assert!(
            saw_cookie.load(Ordering::Acquire),
            "captured cookies must be forwarded on the handoff probe"
        );
        assert!(
            wait_cond(Duration::from_secs(5), || {
                engine.downloads.read().values().any(|d| {
                    d.filename == "handoff_ok.bin" && d.status == DownloadStatus::Completed
                })
            })
            .await,
            "handed-off native HTTP download must complete cleanly"
        );
        let completed = engine
            .downloads
            .read()
            .values()
            .find(|d| d.filename == "handoff_ok.bin")
            .unwrap()
            .clone();
        assert_eq!(completed.engine, "http");
        assert!(completed.supports_range);
        assert_eq!(fs::read(dl_dir.join("handoff_ok.bin")).unwrap(), *payload);

        server.abort();
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn per_guid_browser_stream_pause_and_remove_preserve_sibling_streams() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        let meta = test_meta(dl_dir);

        engine.handle_browser_stream_started(
            &meta,
            "guid-sib-a".into(),
            "https://cdn.example.com/a.bin".into(),
            "a.bin".into(),
            1000,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        engine.handle_browser_stream_started(
            &meta,
            "guid-sib-b".into(),
            "https://cdn.example.com/b.bin".into(),
            "b.bin".into(),
            2000,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );

        let dl_a = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-sib-a")
            .unwrap();
        let dl_b = engine
            .coord
            .lock()
            .browser_stream_download_id("guid-sib-b")
            .unwrap();
        assert_eq!(
            engine.coord.lock().download_stream_guid(&dl_a),
            Some("guid-sib-a")
        );
        assert_eq!(
            engine.coord.lock().download_stream_guid(&dl_b),
            Some("guid-sib-b")
        );

        // Pause ONLY `dl_a` -> `guid-sib-a` detached while sibling `guid-sib-b` continues untouched!
        assert!(engine.pause_download(&dl_a));
        assert!(!engine.coord.lock().has_browser_stream("guid-sib-a"));
        assert!(!engine.coord.lock().download_stream_guid(&dl_a).is_some());
        assert!(engine.coord.lock().has_browser_stream("guid-sib-b"));
        assert_eq!(
            engine.coord.lock().download_stream_guid(&dl_b),
            Some("guid-sib-b")
        );
        engine.handle_browser_stream_progress("guid-sib-b", 1234, 2000, 500.0);
        {
            let map = engine.downloads.read();
            assert_eq!(map.get(&dl_a).unwrap().status, DownloadStatus::Paused);
            let b = map.get(&dl_b).unwrap();
            assert_eq!(b.status, DownloadStatus::Downloading);
            assert_eq!(b.downloaded_bytes, 1234);
        }

        // Remove `dl_b` -> cleans up `guid-sib-b`
        assert!(engine.remove_download(&dl_b, false).await);
        assert!(!engine.coord.lock().has_any_browser_stream());
        assert!(!engine.coord.lock().has_any_browser_stream());

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn finish_claimed_browser_stream_marks_guard_finished_so_extracting_survives_shutdown() {
        use std::io::{Cursor, Write as _};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("c2_shutdown.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = true;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let meta = test_meta(dl_dir.clone());

        // Build a compact deflated ZIP with many entries so extraction spans enough disk ops
        // for shutdown triggered on `Extracting` to interrupt `maybe_extract_completed`.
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
        let zip_bytes = cursor.into_inner();
        let staged_zip = stage_dir.join("browser_archive.part");
        fs::write(&staged_zip, &zip_bytes).unwrap();

        engine.handle_browser_stream_started(
            &meta,
            "guid-c2-zip".into(),
            "https://cdn.example.com/browser_archive.zip".into(),
            "browser_archive.zip".into(),
            zip_bytes.len() as u64,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let claimed = engine
            .claim_browser_stream_finish(
                "guid-c2-zip",
                staged_zip,
                "browser_archive.zip".into(),
                zip_bytes.len() as u64,
            )
            .expect("should claim live browser archive stream");
        let dl_id = claimed.dl_id.clone();

        let mut ev_rx = engine.subscribe();
        let eng_worker = Arc::clone(&engine);
        let finish_handle = tokio::spawn(async move {
            eng_worker.finish_claimed_browser_stream(claimed).await;
        });

        let saw_extracting = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match ev_rx.recv().await {
                    Ok(EngineEvent::DownloadsUpdated(snap)) => {
                        if snap
                            .downloads
                            .iter()
                            .any(|d| d.id == dl_id && d.status == DownloadStatus::Extracting)
                        {
                            return true;
                        }
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if engine
                            .downloads
                            .read()
                            .get(&dl_id)
                            .map(|d| d.status == DownloadStatus::Extracting)
                            .unwrap_or(false)
                        {
                            return true;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return false,
                }
            }
        })
        .await
        .expect("timed out waiting for Extracting on browser archive stream");
        assert!(saw_extracting);

        engine.shutdown().await;
        finish_handle.await.unwrap();

        // C2: Because `finish_claimed_browser_stream` calls `task_guard.mark_finished()` on
        // every non-panicking exit, `ActiveTaskGuard::drop` MUST NOT overwrite `Extracting` -> `Failed`!
        let mem_item = engine.downloads.read().get(&dl_id).unwrap().clone();
        assert_eq!(
            mem_item.status,
            DownloadStatus::Extracting,
            "browser archive stream must remain Extracting after graceful shutdown (not Failed)"
        );
        assert!(mem_item.error.is_empty());
        let db_item = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_id)
            .unwrap();
        assert_eq!(db_item.status, DownloadStatus::Extracting);
        assert!(!engine.coord.lock().is_any_active_task_registered());
    }

    #[tokio::test]
    async fn enqueue_captured_http_download_resets_part_and_chunks_on_conflicting_probe_validators()
    {
        use aether_core::models::ChunkState;

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("c5_probe.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let dl_dir_str = dl_dir.to_string_lossy().into_owned();
        let dead_url = |name: &str| format!("http://127.0.0.1:1/{name}");

        // 1. Conflicting ETag -> resets downloaded_bytes/chunks AND unlinks stale `.aetherpart`
        let mut item_etag = DownloadItem::new(
            "https://host.example/etag_conflict.bin".into(),
            "etag_conflict.bin".into(),
            dl_dir_str.clone(),
        );
        item_etag.engine = "http".into();
        item_etag.status = DownloadStatus::Paused;
        item_etag.downloaded_bytes = 2048;
        item_etag.total_bytes = 4096;
        item_etag.etag = "\"etag-v1\"".into();
        item_etag.last_modified = "Mon, 01 Jan 2026 00:00:00 GMT".into();
        item_etag.supports_range = true;
        item_etag.chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 4095,
            current: 2048,
        }];
        let etag_id = item_etag.id.clone();
        let etag_part = part_path(&dl_dir.join("etag_conflict.bin"));
        fs::write(&etag_part, vec![0xAAu8; 2048]).unwrap();
        engine.db.upsert_download(&item_etag, true).unwrap();
        engine.downloads.write().insert(etag_id.clone(), item_etag);

        let mut meta_etag = test_meta(dl_dir.clone());
        meta_etag.replace_download_id = Some(etag_id.clone());
        let mk_probe =
            |url: String, filename: &str, content_length: u64, etag: &str, last_modified: &str| {
                ProbeResult {
                    status_code: 206,
                    final_url: url,
                    filename: filename.into(),
                    has_content_disposition: false,
                    is_attachment: true,
                    content_length,
                    supports_range: true,
                    etag: etag.into(),
                    last_modified: last_modified.into(),
                    content_type: "application/octet-stream".into(),
                    is_html: false,
                    challenge_detected: None,
                    resolved_cookie_header: String::new(),
                    used_chrome_tls: false,
                }
            };
        let probe_etag_conflict = mk_probe(
            dead_url("etag_conflict.bin"),
            "etag_conflict.bin",
            4096,
            "\"etag-v2\"",
            "Mon, 01 Jan 2026 00:00:00 GMT",
        );
        let (vtx1, vrx1) = oneshot::channel();
        let res1 = engine
            .enqueue_captured_http_download(
                &meta_etag,
                dead_url("etag_conflict.bin"),
                "etag_conflict.bin".into(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(&probe_etag_conflict),
                Some(vtx1),
            )
            .await;
        assert_eq!(res1.as_deref(), Some(etag_id.as_str()));
        let _ = tokio::time::timeout(Duration::from_secs(5), vrx1).await;
        assert!(
            wait_cond(Duration::from_secs(3), || !engine
                .coord
                .lock()
                .is_any_active_task_registered())
            .await
        );
        assert!(
            !etag_part.exists(),
            "stale .aetherpart must be unlinked when probe_hint ETag conflicts"
        );
        {
            let it = engine.downloads.read().get(&etag_id).unwrap().clone();
            assert_eq!(it.downloaded_bytes, 0);
            assert!(it.chunks.is_empty());
            assert_eq!(it.etag, "\"etag-v2\"");
            assert_eq!(it.total_bytes, 4096);
        }

        // 2. Conflicting content_length -> resets transfer state & unlinks stale `.aetherpart`
        let mut item_len = DownloadItem::new(
            "https://host.example/len_conflict.bin".into(),
            "len_conflict.bin".into(),
            dl_dir_str.clone(),
        );
        item_len.engine = "http".into();
        item_len.status = DownloadStatus::Paused;
        item_len.downloaded_bytes = 1024;
        item_len.total_bytes = 4096;
        item_len.supports_range = true;
        item_len.chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 4095,
            current: 1024,
        }];
        let len_id = item_len.id.clone();
        let len_part = part_path(&dl_dir.join("len_conflict.bin"));
        fs::write(&len_part, vec![0xBBu8; 1024]).unwrap();
        engine.db.upsert_download(&item_len, true).unwrap();
        engine.downloads.write().insert(len_id.clone(), item_len);

        let mut meta_len = test_meta(dl_dir.clone());
        meta_len.replace_download_id = Some(len_id.clone());
        let probe_len_conflict = mk_probe(
            dead_url("len_conflict.bin"),
            "len_conflict.bin",
            8192,
            "",
            "",
        );
        let (vtx2, vrx2) = oneshot::channel();
        let res2 = engine
            .enqueue_captured_http_download(
                &meta_len,
                dead_url("len_conflict.bin"),
                "len_conflict.bin".into(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(&probe_len_conflict),
                Some(vtx2),
            )
            .await;
        assert_eq!(res2.as_deref(), Some(len_id.as_str()));
        let _ = tokio::time::timeout(Duration::from_secs(5), vrx2).await;
        assert!(
            wait_cond(Duration::from_secs(3), || !engine
                .coord
                .lock()
                .is_any_active_task_registered())
            .await
        );
        assert!(
            !len_part.exists(),
            "stale .aetherpart must be unlinked when probe_hint content_length conflicts"
        );
        {
            let it = engine.downloads.read().get(&len_id).unwrap().clone();
            assert_eq!(it.downloaded_bytes, 0);
            assert!(it.chunks.is_empty());
            assert_eq!(it.total_bytes, 8192);
        }

        // 3. Matching validators -> preserves resume state & `.aetherpart`!
        let mut item_match = DownloadItem::new(
            "https://host.example/match_ok.bin".into(),
            "match_ok.bin".into(),
            dl_dir_str,
        );
        item_match.engine = "http".into();
        item_match.status = DownloadStatus::Paused;
        item_match.downloaded_bytes = 1500;
        item_match.total_bytes = 4096;
        item_match.etag = "\"same-etag\"".into();
        item_match.last_modified = "Wed, 03 Jan 2026 00:00:00 GMT".into();
        item_match.supports_range = true;
        item_match.chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 4095,
            current: 1500,
        }];
        let match_id = item_match.id.clone();
        let match_part = part_path(&dl_dir.join("match_ok.bin"));
        fs::write(&match_part, vec![0xCCu8; 1500]).unwrap();
        engine.db.upsert_download(&item_match, true).unwrap();
        engine
            .downloads
            .write()
            .insert(match_id.clone(), item_match);

        let mut meta_match = test_meta(dl_dir);
        meta_match.replace_download_id = Some(match_id.clone());
        let probe_matching = mk_probe(
            dead_url("match_ok.bin"),
            "match_ok.bin",
            4096,
            "\"same-etag\"",
            "Wed, 03 Jan 2026 00:00:00 GMT",
        );
        let (vtx3, vrx3) = oneshot::channel();
        let res3 = engine
            .enqueue_captured_http_download(
                &meta_match,
                dead_url("match_ok.bin"),
                "match_ok.bin".into(),
                HashMap::new(),
                "example".into(),
                "direct".into(),
                Some(&probe_matching),
                Some(vtx3),
            )
            .await;
        assert_eq!(res3.as_deref(), Some(match_id.as_str()));
        let _ = tokio::time::timeout(Duration::from_secs(5), vrx3).await;
        assert!(
            wait_cond(Duration::from_secs(3), || !engine
                .coord
                .lock()
                .is_any_active_task_registered())
            .await
        );
        assert!(
            match_part.exists(),
            "matching validators must preserve valid .aetherpart for HTTP resume"
        );
        {
            let it = engine.downloads.read().get(&match_id).unwrap().clone();
            assert_eq!(it.downloaded_bytes, 1500);
            assert_eq!(it.chunks.len(), 1);
            assert_eq!(it.etag, "\"same-etag\"");
        }

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn browser_stream_failed_emits_download_failed_notification() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("m11_browser_fail.db")).unwrap();
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.notifications = false; // prevent OS popup while still emitting EngineEvent::Notification
            })
            .unwrap();
        let meta = test_meta(dl_dir);
        let mut imp_rx = engine.subscribe_imperative();

        engine.handle_browser_stream_started(
            &meta,
            "guid-fail-notif".into(),
            "https://cdn.example.com/broken.bin".into(),
            "broken.bin".into(),
            1000,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        engine.handle_browser_stream_failed("guid-fail-notif", "connection reset");

        let mut saw_failed_notif = false;
        while let Ok(ev) = imp_rx.try_recv() {
            if let EngineEvent::Notification { title, body } = ev
                && title == "Download Failed"
                && body.contains("broken.bin")
                && body.contains("connection reset")
            {
                saw_failed_notif = true;
            }
        }
        assert!(
            saw_failed_notif,
            "handle_browser_stream_failed must emit a Download Failed notification when not shutting down"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn pause_resume_during_browser_stream_move_preserves_file_and_completes() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("pause_resume_webkit.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = false;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let meta = test_meta(dl_dir.clone());

        let payload = b"precious-browser-stream-download-bytes";
        engine.handle_browser_stream_started(
            &meta,
            "guid-pause-resume".into(),
            "https://cdn.example.com/movie.bin".into(),
            "movie.bin".into(),
            payload.len() as u64,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged = stage_dir.join("movie.bin.part");
        fs::write(&staged, payload).unwrap();

        let claimed = engine
            .claim_browser_stream_finish(
                "guid-pause-resume",
                staged.clone(),
                "movie.bin".into(),
                payload.len() as u64,
            )
            .expect("should claim active browser stream");
        let dl_id = claimed.dl_id.clone();

        // Simulate the move to `final_dest` completing while staging still exists (copy-fallback window).
        let final_dest = dl_dir.join("movie.bin");
        fs::copy(&staged, &final_dest).unwrap();

        // User triggers Pause -> Resume while the move is in flight!
        // `pause_download` transitions status to Paused; `force_start_download` (or resume +
        // scheduler) bumps `worker_run_ids` and spawns a successor worker waiting on `prior_exits`.
        assert!(engine.pause_download(&dl_id));
        assert!(engine.force_start_download(&dl_id));
        assert!(
            !engine.is_current_worker(&dl_id, claimed.run_id),
            "Pause -> Resume must have bumped worker_run_ids"
        );
        assert!(
            !claimed.cancel_tok.load(Ordering::Acquire),
            "Pause -> Resume must NOT mark the finishing stream cancelled"
        );

        // Finishing browser stream calls `finalize_moved_browser_stream` -> must preserve `final_dest`
        // and transition the item cleanly to `Completed`!
        let proceed_extract = engine.finalize_moved_browser_stream(
            &claimed.dl_id,
            claimed.run_id,
            &claimed.cancel_tok,
            &claimed.save_dir,
            "movie.bin",
            &final_dest,
            payload.len() as u64,
        );
        assert!(!proceed_extract);
        let _ = safe_unlink(&staged);

        // Release finishing stream's ActiveTaskGuard so the resumed worker unblocks from `prior_exits`.
        let mut guard = claimed.task_guard;
        guard.mark_finished();
        drop(guard);

        // Wait for the resumed worker to finish its clean no-op exit.
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await,
            "resumed successor worker should exit cleanly as a no-op"
        );

        assert_eq!(
            fs::read(&final_dest).unwrap(),
            payload,
            "Pause -> Resume during browser-stream move MUST preserve final_dest on disk"
        );
        let mem_item = engine.downloads.read().get(&dl_id).unwrap().clone();
        assert_eq!(mem_item.status, DownloadStatus::Completed);
        assert!(mem_item.completed_at.is_some());
        assert_eq!(mem_item.downloaded_bytes, payload.len() as u64);
        assert!(
            mem_item.error.is_empty(),
            "resumed worker must not overwrite Completed item with error: {}",
            mem_item.error
        );
        let db_item = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_id)
            .unwrap();
        assert_eq!(db_item.status, DownloadStatus::Completed);
        assert!(db_item.completed_at.is_some());

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn pause_resume_shutdown_during_browser_stream_move_preserves_file_and_persists_state() {
        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("gap_a_shutdown.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = false;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let meta = test_meta(dl_dir.clone());

        // 1. Regular file: Pause -> Resume -> Shutdown during move must preserve `final_dest`
        //    and persist `Completed` to SQLite without the successor worker clobbering it.
        let payload = b"gap-a-precious-regular-payload";
        engine.handle_browser_stream_started(
            &meta,
            "guid-gap-a-bin".into(),
            "https://cdn.example.com/gap_a.bin".into(),
            "gap_a.bin".into(),
            payload.len() as u64,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_bin = stage_dir.join("gap_a.bin.part");
        fs::write(&staged_bin, payload).unwrap();
        let claimed_bin = engine
            .claim_browser_stream_finish(
                "guid-gap-a-bin",
                staged_bin.clone(),
                "gap_a.bin".into(),
                payload.len() as u64,
            )
            .expect("should claim active browser stream");
        let dl_bin = claimed_bin.dl_id.clone();
        let final_bin = dl_dir.join("gap_a.bin");
        fs::copy(&staged_bin, &final_bin).unwrap();

        assert!(engine.pause_download(&dl_bin));
        assert!(engine.force_start_download(&dl_bin));
        assert!(!engine.is_current_worker(&dl_bin, claimed_bin.run_id));
        assert!(engine.has_active_worker(&dl_bin));

        // Simulate `shutdown()` setting `shutting_down` and cancelling active task tokens while
        // preserving `worker_run_ids`.
        engine.shutting_down.store(true, Ordering::Release);
        claimed_bin.cancel_tok.store(true, Ordering::Release);

        let proceed = engine.finalize_moved_browser_stream(
            &claimed_bin.dl_id,
            claimed_bin.run_id,
            &claimed_bin.cancel_tok,
            &claimed_bin.save_dir,
            "gap_a.bin",
            &final_bin,
            payload.len() as u64,
        );
        assert!(!proceed);
        let _ = safe_unlink(&staged_bin);
        let mut guard_bin = claimed_bin.task_guard;
        guard_bin.mark_finished();
        drop(guard_bin);

        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await,
            "resumed successor worker should unblock and exit cleanly during shutdown"
        );
        assert_eq!(
            fs::read(&final_bin).unwrap(),
            payload,
            "Pause -> Resume -> Shutdown during move MUST preserve final_dest on disk"
        );
        let mem_bin = engine.downloads.read().get(&dl_bin).unwrap().clone();
        assert_eq!(mem_bin.status, DownloadStatus::Completed);
        assert!(mem_bin.completed_at.is_some());
        assert_eq!(mem_bin.downloaded_bytes, payload.len() as u64);
        let db_bin = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_bin)
            .unwrap();
        assert_eq!(db_bin.status, DownloadStatus::Completed);
        assert!(db_bin.completed_at.is_some());

        // 2. Auto-extract archive: Pause -> Resume -> Shutdown during move must preserve
        //    `final_dest` and persist `Extracting` for startup recovery!
        engine.shutting_down.store(false, Ordering::Release);
        engine
            .update_settings(|s| {
                s.auto_extract = true;
            })
            .unwrap();
        let zip_payload = b"PK-gap-a-archive";
        engine.handle_browser_stream_started(
            &meta,
            "guid-gap-a-zip".into(),
            "https://cdn.example.com/gap_a.zip".into(),
            "gap_a.zip".into(),
            zip_payload.len() as u64,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_zip = stage_dir.join("gap_a.zip.part");
        fs::write(&staged_zip, zip_payload).unwrap();
        let claimed_zip = engine
            .claim_browser_stream_finish(
                "guid-gap-a-zip",
                staged_zip.clone(),
                "gap_a.zip".into(),
                zip_payload.len() as u64,
            )
            .expect("should claim active archive browser stream");
        let dl_zip = claimed_zip.dl_id.clone();
        let final_zip = dl_dir.join("gap_a.zip");
        fs::copy(&staged_zip, &final_zip).unwrap();

        assert!(engine.pause_download(&dl_zip));
        assert!(engine.force_start_download(&dl_zip));
        assert!(!engine.is_current_worker(&dl_zip, claimed_zip.run_id));

        engine.shutting_down.store(true, Ordering::Release);
        claimed_zip.cancel_tok.store(true, Ordering::Release);

        assert!(!engine.finalize_moved_browser_stream(
            &claimed_zip.dl_id,
            claimed_zip.run_id,
            &claimed_zip.cancel_tok,
            &claimed_zip.save_dir,
            "gap_a.zip",
            &final_zip,
            zip_payload.len() as u64,
        ));
        let _ = safe_unlink(&staged_zip);
        let mut guard_zip = claimed_zip.task_guard;
        guard_zip.mark_finished();
        drop(guard_zip);

        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await
        );
        assert_eq!(fs::read(&final_zip).unwrap(), zip_payload);
        let db_zip = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_zip)
            .unwrap();
        assert_eq!(db_zip.status, DownloadStatus::Extracting);
        assert!(db_zip.completed_at.is_none());

        // 3. Explicit cancel via `cancel_all_tasks_for` (redownload/remove) removes `dl_id` from
        //    `worker_run_ids`, so subsequent shutdown MUST still unlink orphaned `final_dest`!
        engine.shutting_down.store(false, Ordering::Release);
        engine
            .update_settings(|s| {
                s.auto_extract = false;
            })
            .unwrap();
        engine.handle_browser_stream_started(
            &meta,
            "guid-gap-a-cancel".into(),
            "https://cdn.example.com/gap_a_cancel.bin".into(),
            "gap_a_cancel.bin".into(),
            12,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_cancel = stage_dir.join("gap_a_cancel.part");
        fs::write(&staged_cancel, b"cancel-bytes").unwrap();
        let claimed_cancel = engine
            .claim_browser_stream_finish(
                "guid-gap-a-cancel",
                staged_cancel.clone(),
                "gap_a_cancel.bin".into(),
                12,
            )
            .expect("should claim cancel stream");
        let final_cancel = dl_dir.join("gap_a_cancel.bin");
        fs::rename(&staged_cancel, &final_cancel).unwrap();
        let _ = engine.cancel_all_tasks_for(&claimed_cancel.dl_id);
        assert!(!engine.has_active_worker(&claimed_cancel.dl_id));
        engine.shutting_down.store(true, Ordering::Release);
        assert!(!engine.finalize_moved_browser_stream(
            &claimed_cancel.dl_id,
            claimed_cancel.run_id,
            &claimed_cancel.cancel_tok,
            &claimed_cancel.save_dir,
            "gap_a_cancel.bin",
            &final_cancel,
            12,
        ));
        assert!(
            fs::symlink_metadata(&final_cancel).is_err(),
            "explicitly cancelled stream (absent from worker_run_ids) must unlink final_dest even on shutdown"
        );
        let mut guard_cancel = claimed_cancel.task_guard;
        guard_cancel.mark_finished();
        drop(guard_cancel);

        engine.shutting_down.store(false, Ordering::Release);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn pause_resume_before_browser_stream_move_starts_moves_and_completes_file() {
        use std::io::{Cursor, Write as _};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("gap_b_pre_move.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = false;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let meta = test_meta(dl_dir.clone());

        // 1. Regular file: Pause -> Resume BEFORE `finish_claimed_browser_stream_inner` begins
        //    moving `staging_path` -> must still move `staging_path` to `final_dest` and complete!
        let payload = b"gap-b-finished-staging-file-bytes";
        engine.handle_browser_stream_started(
            &meta,
            "guid-gap-b-bin".into(),
            "https://cdn.example.com/gap_b.bin".into(),
            "gap_b.bin".into(),
            payload.len() as u64,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_bin = stage_dir.join("gap_b.bin.part");
        fs::write(&staged_bin, payload).unwrap();
        let claimed_bin = engine
            .claim_browser_stream_finish(
                "guid-gap-b-bin",
                staged_bin.clone(),
                "gap_b.bin".into(),
                payload.len() as u64,
            )
            .expect("should claim active browser stream");
        let dl_bin = claimed_bin.dl_id.clone();

        // Pause -> Resume happens BEFORE `finish_claimed_browser_stream` runs (move not started yet!).
        assert!(engine.pause_download(&dl_bin));
        assert!(engine.force_start_download(&dl_bin));
        assert!(
            !engine.is_current_worker(&dl_bin, claimed_bin.run_id),
            "Pause -> Resume must bump worker_run_ids before move starts"
        );
        assert!(!claimed_bin.cancel_tok.load(Ordering::Acquire));
        assert!(staged_bin.exists());

        engine.finish_claimed_browser_stream(claimed_bin).await;
        assert!(
            wait_cond(Duration::from_secs(3), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await,
            "resumed successor worker should exit cleanly after finishing stream completes"
        );

        let final_bin = dl_dir.join("gap_b.bin");
        assert_eq!(
            fs::read(&final_bin).unwrap(),
            payload,
            "Pause -> Resume before move starts MUST move staging_path to final_dest"
        );
        assert!(
            fs::symlink_metadata(&staged_bin).is_err(),
            "staging_path must be moved/cleaned after completion"
        );
        let mem_bin = engine.downloads.read().get(&dl_bin).unwrap().clone();
        assert_eq!(mem_bin.status, DownloadStatus::Completed);
        assert!(mem_bin.completed_at.is_some());
        assert_eq!(mem_bin.downloaded_bytes, payload.len() as u64);
        assert!(mem_bin.error.is_empty());
        let db_bin = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_bin)
            .unwrap();
        assert_eq!(db_bin.status, DownloadStatus::Completed);
        assert!(db_bin.completed_at.is_some());

        // 2. Auto-extract ZIP archive: Pause -> Resume BEFORE move starts must move, extract,
        //    and complete cleanly without the successor worker interfering!
        engine
            .update_settings(|s| {
                s.auto_extract = true;
            })
            .unwrap();
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("hello_gap_b.txt", opts).unwrap();
            zw.write_all(b"extracted-from-gap-b").unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();
        engine.handle_browser_stream_started(
            &meta,
            "guid-gap-b-zip".into(),
            "https://cdn.example.com/gap_b_bundle.zip".into(),
            "gap_b_bundle.zip".into(),
            zip_bytes.len() as u64,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_zip = stage_dir.join("gap_b_bundle.zip.part");
        fs::write(&staged_zip, &zip_bytes).unwrap();
        let claimed_zip = engine
            .claim_browser_stream_finish(
                "guid-gap-b-zip",
                staged_zip.clone(),
                "gap_b_bundle.zip".into(),
                zip_bytes.len() as u64,
            )
            .expect("should claim active zip browser stream");
        let dl_zip = claimed_zip.dl_id.clone();

        assert!(engine.pause_download(&dl_zip));
        assert!(engine.force_start_download(&dl_zip));
        assert!(!engine.is_current_worker(&dl_zip, claimed_zip.run_id));

        engine.finish_claimed_browser_stream(claimed_zip).await;
        assert!(
            wait_cond(Duration::from_secs(5), || {
                !engine.coord.lock().is_any_active_task_registered()
            })
            .await
        );

        let final_zip = dl_dir.join("gap_b_bundle.zip");
        assert_eq!(fs::read(&final_zip).unwrap(), zip_bytes);
        let mem_zip = engine.downloads.read().get(&dl_zip).unwrap().clone();
        assert_eq!(mem_zip.status, DownloadStatus::Completed);
        assert!(mem_zip.completed_at.is_some());
        assert!(!mem_zip.extracted_dir.is_empty());
        assert_eq!(
            fs::read(Path::new(&mem_zip.extracted_dir).join("hello_gap_b.txt")).unwrap(),
            b"extracted-from-gap-b"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn finalize_moved_browser_stream_atomically_transitions_status_preventing_post_move_pause_resume_race()
     {
        use std::io::{Cursor, Write as _};
        use zip::write::SimpleFileOptions;
        use zip::{AesMode, CompressionMethod, ZipWriter};

        let dir = tempdir().unwrap();
        let dl_dir = dir.path().join("downloads");
        let stage_dir = dir.path().join("staging");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("p3_e1_browser.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());
        engine
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.auto_extract = false;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let meta = test_meta(dl_dir.clone());

        let sensitive_headers = || {
            let mut h = HashMap::new();
            h.insert("Cookie".into(), "sid=secret-cookie".into());
            h.insert("Authorization".into(), "Bearer secret-token".into());
            h.insert("Referer".into(), "https://cdn.example.com/dl".into());
            h
        };

        // 1. Regular file with Pause arriving during move (`is_current == true`, `status == Paused`):
        //    `finalize_moved_browser_stream` MUST atomically commit `Completed`, strip sensitive
        //    headers, clear `worker_run_ids`, and prevent subsequent Resume/ForceStart from
        //    spawning a successor worker that would fail with stripped headers or overwrite disk.
        let payload = b"p3-e1-browser-stream-finished-bytes";
        engine.handle_browser_stream_started(
            &meta,
            "guid-p3-bin".into(),
            "https://cdn.example.com/p3_movie.bin".into(),
            "p3_movie.bin".into(),
            payload.len() as u64,
            sensitive_headers(),
            "example".into(),
            "direct".into(),
        );
        let staged_bin = stage_dir.join("p3_movie.bin.part");
        fs::write(&staged_bin, payload).unwrap();
        let claimed_bin = engine
            .claim_browser_stream_finish(
                "guid-p3-bin",
                staged_bin.clone(),
                "p3_movie.bin".into(),
                payload.len() as u64,
            )
            .expect("should claim active browser stream");
        let dl_bin = claimed_bin.dl_id.clone();
        let final_bin = dl_dir.join("p3_movie.bin");
        fs::rename(&staged_bin, &final_bin).unwrap();

        // Pause arrives during the move (`is_current` stays true because ActiveTaskHandle is live).
        assert!(engine.pause_download(&dl_bin));
        assert!(engine.is_current_worker(&dl_bin, claimed_bin.run_id));
        assert_eq!(
            engine.downloads.read().get(&dl_bin).unwrap().status,
            DownloadStatus::Paused
        );

        let proceed_bin = engine.finalize_moved_browser_stream(
            &dl_bin,
            claimed_bin.run_id,
            &claimed_bin.cancel_tok,
            &claimed_bin.save_dir,
            "p3_movie.bin",
            &final_bin,
            payload.len() as u64,
        );
        assert!(
            !proceed_bin,
            "non-extractable browser stream must atomically complete inside finalize_moved_browser_stream"
        );
        assert!(
            !engine.has_active_worker(&dl_bin),
            "worker_run_ids must be cleared once Completed is committed"
        );
        // Resume / ForceStart MUST now be rejected because the item is already Completed!
        assert!(!engine.resume_download(&dl_bin));
        assert!(!engine.force_start_download(&dl_bin));

        let mut g_bin = claimed_bin.task_guard;
        g_bin.mark_finished();
        drop(g_bin);

        assert_eq!(fs::read(&final_bin).unwrap(), payload);
        let mem_bin = engine.downloads.read().get(&dl_bin).unwrap().clone();
        assert_eq!(mem_bin.status, DownloadStatus::Completed);
        assert!(mem_bin.completed_at.is_some());
        assert_eq!(mem_bin.downloaded_bytes, payload.len() as u64);
        assert!(!mem_bin.extra_headers.contains_key("Cookie"));
        assert!(!mem_bin.extra_headers.contains_key("Authorization"));
        assert_eq!(
            mem_bin.extra_headers.get("Referer").map(String::as_str),
            Some("https://cdn.example.com/dl")
        );
        let db_bin = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == dl_bin)
            .unwrap();
        assert_eq!(db_bin.status, DownloadStatus::Completed);
        assert!(db_bin.completed_at.is_some());

        // 2. Encrypted ZIP with `auto_extract = false`: atomically commits `Completed`, blocks
        //    Pause/Resume, and post-lock read-only `probe_completed_archive_encryption` updates
        //    only `password_protected` + emits `ArchivePasswordDetected { is_completed: true }`.
        let mut enc_cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut enc_cur);
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .with_aes_encryption(AesMode::Aes256, "s3cr3t");
            zw.start_file("secret.txt", opts).unwrap();
            zw.write_all(b"encrypted-payload").unwrap();
            zw.finish().unwrap();
        }
        let enc_bytes = enc_cur.into_inner();
        engine.handle_browser_stream_started(
            &meta,
            "guid-p3-enc".into(),
            "https://cdn.example.com/locked_p3.zip".into(),
            "locked_p3.zip".into(),
            enc_bytes.len() as u64,
            sensitive_headers(),
            "example".into(),
            "direct".into(),
        );
        let staged_enc = stage_dir.join("locked_p3.zip.part");
        fs::write(&staged_enc, &enc_bytes).unwrap();
        let claimed_enc = engine
            .claim_browser_stream_finish(
                "guid-p3-enc",
                staged_enc.clone(),
                "locked_p3.zip".into(),
                enc_bytes.len() as u64,
            )
            .expect("should claim encrypted zip browser stream");
        let dl_enc = claimed_enc.dl_id.clone();
        let final_enc = dl_dir.join("locked_p3.zip");
        fs::rename(&staged_enc, &final_enc).unwrap();

        let mut imp_rx = engine.subscribe_imperative();
        assert!(!engine.finalize_moved_browser_stream(
            &dl_enc,
            claimed_enc.run_id,
            &claimed_enc.cancel_tok,
            &claimed_enc.save_dir,
            "locked_p3.zip",
            &final_enc,
            enc_bytes.len() as u64,
        ));
        assert!(!engine.pause_download(&dl_enc));
        assert!(!engine.force_start_download(&dl_enc));
        engine
            .probe_completed_archive_encryption(&dl_enc, &final_enc, &claimed_enc.cancel_tok)
            .await;

        let mut g_enc = claimed_enc.task_guard;
        g_enc.mark_finished();
        drop(g_enc);

        let mem_enc = engine.downloads.read().get(&dl_enc).unwrap().clone();
        assert_eq!(mem_enc.status, DownloadStatus::Completed);
        assert!(mem_enc.password_protected);
        let mut saw_pw_event = false;
        while let Ok(ev) = imp_rx.try_recv() {
            if let EngineEvent::ArchivePasswordDetected {
                download_id,
                is_completed,
                ..
            } = ev
                && download_id == dl_enc
                && is_completed
            {
                saw_pw_event = true;
            }
        }
        assert!(
            saw_pw_event,
            "read-only post-completion probe must emit ArchivePasswordDetected"
        );

        // 3. Auto-extract ZIP with Pause arriving during move (`is_current == true`):
        //    `finalize_moved_browser_stream` MUST atomically transition `Paused -> Extracting`
        //    before releasing lock so Resume / ForceStart cannot spawn a competing successor
        //    before `maybe_extract_completed` runs!
        engine
            .update_settings(|s| {
                s.auto_extract = true;
            })
            .unwrap();
        let mut zip_cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut zip_cur);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("p3_inside.txt", opts).unwrap();
            zw.write_all(b"p3-auto-extracted-content").unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = zip_cur.into_inner();
        engine.handle_browser_stream_started(
            &meta,
            "guid-p3-zip".into(),
            "https://cdn.example.com/p3_pack.zip".into(),
            "p3_pack.zip".into(),
            zip_bytes.len() as u64,
            sensitive_headers(),
            "example".into(),
            "direct".into(),
        );
        let staged_zip = stage_dir.join("p3_pack.zip.part");
        fs::write(&staged_zip, &zip_bytes).unwrap();
        let claimed_zip = engine
            .claim_browser_stream_finish(
                "guid-p3-zip",
                staged_zip.clone(),
                "p3_pack.zip".into(),
                zip_bytes.len() as u64,
            )
            .expect("should claim zip browser stream");
        let dl_zip = claimed_zip.dl_id.clone();
        let final_zip = dl_dir.join("p3_pack.zip");
        fs::rename(&staged_zip, &final_zip).unwrap();

        assert!(engine.pause_download(&dl_zip));
        assert!(engine.is_current_worker(&dl_zip, claimed_zip.run_id));
        assert!(
            engine.finalize_moved_browser_stream(
                &dl_zip,
                claimed_zip.run_id,
                &claimed_zip.cancel_tok,
                &claimed_zip.save_dir,
                "p3_pack.zip",
                &final_zip,
                zip_bytes.len() as u64,
            ),
            "auto-extract archive must proceed to maybe_extract_completed"
        );
        assert_eq!(
            engine.downloads.read().get(&dl_zip).unwrap().status,
            DownloadStatus::Extracting,
            "status must already be Extracting before releasing lock"
        );
        // Neither Pause nor Resume nor ForceStart can interfere while Extracting!
        assert!(!engine.pause_download(&dl_zip));
        assert!(!engine.resume_download(&dl_zip));
        assert!(!engine.force_start_download(&dl_zip));
        assert!(engine.is_current_worker(&dl_zip, claimed_zip.run_id));

        let mut outcome = engine
            .maybe_extract_completed(
                &dl_zip,
                claimed_zip.run_id,
                &final_zip,
                &claimed_zip.cancel_tok,
            )
            .await
            .expect("maybe_extract_completed must succeed");
        let dec = engine.finalize_post_extract_step(
            &dl_zip,
            claimed_zip.run_id,
            &claimed_zip.cancel_tok,
            &mut outcome,
        );
        assert!(matches!(dec, PostExtractDecision::Completed(_)));
        let mut g_zip = claimed_zip.task_guard;
        g_zip.mark_finished();
        drop(g_zip);

        let mem_zip = engine.downloads.read().get(&dl_zip).unwrap().clone();
        assert_eq!(mem_zip.status, DownloadStatus::Completed);
        assert!(!mem_zip.extracted_dir.is_empty());
        assert_eq!(
            fs::read(Path::new(&mem_zip.extracted_dir).join("p3_inside.txt")).unwrap(),
            b"p3-auto-extracted-content"
        );

        // 4. Concurrent removal before `finalize_moved_browser_stream`: must NEVER resurrect
        //    the deleted item and must unlink orphaned `final_dest`.
        engine
            .update_settings(|s| {
                s.auto_extract = false;
            })
            .unwrap();
        engine.handle_browser_stream_started(
            &meta,
            "guid-p3-del".into(),
            "https://cdn.example.com/deleted.bin".into(),
            "deleted.bin".into(),
            10,
            HashMap::new(),
            "example".into(),
            "direct".into(),
        );
        let staged_del = stage_dir.join("deleted.bin.part");
        fs::write(&staged_del, b"0123456789").unwrap();
        let claimed_del = engine
            .claim_browser_stream_finish(
                "guid-p3-del",
                staged_del.clone(),
                "deleted.bin".into(),
                10,
            )
            .expect("should claim stream before removal");
        let dl_del = claimed_del.dl_id.clone();
        let final_del = dl_dir.join("deleted.bin");
        fs::rename(&staged_del, &final_del).unwrap();

        engine.downloads.write().remove(&dl_del);
        assert!(!engine.finalize_moved_browser_stream(
            &dl_del,
            claimed_del.run_id,
            &claimed_del.cancel_tok,
            &claimed_del.save_dir,
            "deleted.bin",
            &final_del,
            10,
        ));
        assert!(!engine.downloads.read().contains_key(&dl_del));
        assert!(
            fs::symlink_metadata(&final_del).is_err(),
            "orphaned final_dest for removed item must be unlinked"
        );
        let mut g_del = claimed_del.task_guard;
        g_del.mark_finished();
        drop(g_del);

        engine.shutdown().await;
    }
}
