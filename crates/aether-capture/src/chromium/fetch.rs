// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! CDP event pump, popunder killer, Fetch Request/Response pre-intercept (with Fileq
//! single-slot contention recovery), and `Browser.downloadWillBegin`/`downloadProgress`
//! fallback streaming + optional HTTP probe-and-handoff callback.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::sync::{broadcast, oneshot, Notify, Semaphore};
use tracing::{debug, info, warn};
use url::Url;

use aether_core::quotas::host_key_from_url;
use aether_core::security::sanitize_filename;

use crate::cdp::{CdpClient, CdpEvent, DEFAULT_ISOLATED_WORLD_NAME};
use crate::cookies::cookie_header_for_url;
use crate::policy::{
    build_capture_request_headers, classify_cdp_response_download, guess_preintercept_filename,
    is_ad_or_tracker_url, is_ad_shortener_url, is_allowed_capture_navigation,
    is_allowed_subframe_download, is_blocked_internal_capture_target, is_direct_binary_extension,
    is_known_file_host, is_preintercept_bypassed, is_preintercept_download_url,
    is_slot_contention_reason, mark_preintercept_bypass, should_keep_browser_stream,
    validate_capture_target_url, CdpResponseClassification, DEFAULT_CAPTURE_USER_AGENT,
};
use crate::{CaptureActivity, CaptureEvent, CaptureResult, PreInterceptInfo, PreInterceptVerdict};

use super::launcher::{resolve_safe_staging_path, unlink_safe_staging_file};
use super::{
    is_internal_browser_url, CaptureSessionManager, LiveBrowserDownload, ManagerShared,
    SessionContext, SessionInner, SLOT_RELEASE_WAIT_MS,
};

const MAX_CONCURRENT_SLOW_CDP_TASKS: usize = 16;

fn is_blank_target_url(turl_low: &str) -> bool {
    turl_low.is_empty()
        || turl_low == "about:blank"
        || turl_low.starts_with("about:blank#")
        || turl_low.starts_with("about:srcdoc")
}

/// Only treat a pre-intercept verdict as single-slot contention when Chromium actually holds
/// a confirmed Response-stage download socket open; at Request stage (or unconfirmed Response),
/// Chromium holds no server slot so we must bypass and resume the browser instead of aborting.
pub(super) fn should_treat_preintercept_as_slot_busy(
    verdict: &PreInterceptVerdict,
    is_response_stage: bool,
    resp_confirmed_dl: bool,
) -> bool {
    match verdict {
        PreInterceptVerdict::SlotContention { .. } => is_response_stage && resp_confirmed_dl,
        PreInterceptVerdict::Rejected { reason } => {
            is_response_stage && resp_confirmed_dl && is_slot_contention_reason(reason)
        }
        PreInterceptVerdict::Claimed => false,
    }
}

struct ClearInFlightDownloadGuard {
    shared: Arc<ManagerShared>,
    guid: String,
    active: bool,
}

impl ClearInFlightDownloadGuard {
    fn new(shared: Arc<ManagerShared>, guid: String) -> Self {
        Self {
            shared,
            guid,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ClearInFlightDownloadGuard {
    fn drop(&mut self) {
        if self.active {
            let mut inner = self.shared.inner.lock();
            inner.in_flight_download_begins.remove(&self.guid);
            inner.pending_download_progress.remove(&self.guid);
            inner.handoff_cancelled_guids.remove(&self.guid);
        }
    }
}

enum ProgressApplyOutcome {
    None,
    Completed {
        dl: Box<LiveBrowserDownload>,
        stage_root: PathBuf,
    },
    Canceled {
        guid: String,
        part_path: PathBuf,
        stage_root: PathBuf,
        session_seq: u64,
    },
}

fn apply_download_progress_locked(
    inner: &mut SessionInner,
    params: &Value,
) -> ProgressApplyOutcome {
    let guid = params.get("guid").and_then(|v| v.as_str()).unwrap_or("");
    if guid.is_empty() {
        return ProgressApplyOutcome::None;
    }
    let state_str = params.get("state").and_then(|v| v.as_str()).unwrap_or("");
    let received = params
        .get("receivedBytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let total = params
        .get("totalBytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let file_path_str = params
        .get("filePath")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let stage_root = inner.staging_dir.clone();
    let Some(dl) = inner.live_downloads.get_mut(guid) else {
        return ProgressApplyOutcome::None;
    };
    let now = Instant::now();
    let dt = now
        .saturating_duration_since(dl.last_tick)
        .as_secs_f64()
        .max(0.05);
    let delta = received.saturating_sub(dl.last_bytes);
    if delta > 0 {
        let inst_bps = (delta as f64) / dt;
        dl.ewma_bps = if dl.ewma_bps <= 0.0 {
            inst_bps
        } else {
            0.35 * inst_bps + 0.65 * dl.ewma_bps
        };
        dl.last_tick = now;
    }
    dl.last_bytes = received;
    dl.received_bytes = received;
    if total > 0 {
        dl.total_bytes = total;
    }
    if !file_path_str.is_empty() {
        if let Some(safe_fp) =
            resolve_safe_staging_path(file_path_str, &[stage_root.as_path()])
        {
            dl.part_path = safe_fp;
        } else {
            warn!(guid, "Refused Browser.downloadProgress filePath outside staging_dir");
        }
    }
    let speed_bps = dl.ewma_bps;
    let tot = dl.total_bytes;
    let cancelled = dl.cancelled;
    let was_completed = dl.completed;

    let mut outcome = ProgressApplyOutcome::None;
    if state_str == "completed" && !dl.completed && !dl.cancelled {
        dl.completed = true;
        outcome = ProgressApplyOutcome::Completed {
            dl: Box::new(dl.clone()),
            stage_root,
        };
    } else if state_str == "canceled" && !dl.cancelled && !dl.completed {
        dl.cancelled = true;
        outcome = ProgressApplyOutcome::Canceled {
            guid: guid.to_string(),
            part_path: dl.part_path.clone(),
            stage_root,
            session_seq: dl.session_seq,
        };
    }
    if !cancelled && !was_completed {
        inner.emit(CaptureEvent::BrowserStreamProgress {
            guid: guid.to_string(),
            received_bytes: received,
            total_bytes: tot,
            speed_bps,
        });
    }
    if state_str == "canceled" && !was_completed {
        inner.live_downloads.remove(guid);
    }
    outcome
}

impl CaptureSessionManager {
    // -----------------------------------------------------------------------
    // CDP Event Pump (Target popunder killer, Fetch pre-intercept, Downloads)
    // -----------------------------------------------------------------------

    pub(super) fn spawn_cdp_event_pump(
        &self,
        cdp: CdpClient,
        mut rx: broadcast::Receiver<CdpEvent>,
    ) {
        let mgr = self.clone();
        let slow_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SLOW_CDP_TASKS));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    ev = rx.recv() => {
                        match ev {
                            Ok(cdp_ev) => mgr.dispatch_cdp_event_from_pump(cdp_ev, &slow_sem).await,
                            Err(broadcast::error::RecvError::Lagged(n)) => {
                                debug!(n, "CDP event pump lagged");
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = cdp.wait_disconnected() => break,
                }
            }
            mgr.on_ws_disconnect(&cdp).await;
        });
    }

    /// Dispatch a CDP event without ever awaiting multi-second RPCs (`export_cookies_persist`,
    /// `Browser.downloadWillBegin` probe/handoff, `finish_unwrap`, `close_internal`) inline on
    /// the serial pump so `Fetch.requestPaused` and `Target.targetCreated` run with zero lag.
    async fn dispatch_cdp_event_from_pump(&self, ev: CdpEvent, slow_sem: &Arc<Semaphore>) {
        match ev.method.as_str() {
            "Target.attachedToTarget" => self.on_target_attached(&ev.params).await,
            "Target.detachedFromTarget" => self.on_target_detached(&ev.params),
            "Target.targetCreated" | "Target.targetInfoChanged" => {
                self.on_target_changed_inner(&ev.params, Some(slow_sem))
                    .await;
            }
            "Target.targetDestroyed" => self.on_target_destroyed(&ev.params).await,
            "Fetch.authRequired" => {
                self.on_fetch_auth_required(&ev.params, ev.session_id.as_deref());
            }
            "Fetch.requestPaused" => {
                self.on_fetch_request_paused_inner(
                    &ev.params,
                    ev.session_id.as_deref(),
                    Some(slow_sem),
                )
                .await;
            }
            "Browser.downloadWillBegin" => {
                if let Some(guid) = ev
                    .params
                    .get("guid")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    let mut inner = self.shared.inner.lock();
                    if inner.in_flight_download_begins.len() < 256 {
                        inner.in_flight_download_begins.insert(guid.to_string());
                    }
                }
                let mgr = self.clone();
                let params = ev.params;
                let sem = Arc::clone(slow_sem);
                tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await.ok();
                    mgr.on_download_will_begin(&params).await;
                });
            }
            "Browser.downloadProgress" => self.on_download_progress(&ev.params).await,
            _ => {}
        }
    }

    pub(super) async fn on_ws_disconnect(&self, disconnected_cdp: &CdpClient) {
        let (drained, stage_root): (Vec<LiveBrowserDownload>, PathBuf) = {
            let mut inner = self.shared.inner.lock();
            if !inner
                .cdp
                .as_ref()
                .is_some_and(|c| c.same_connection(disconnected_cdp))
            {
                return;
            }
            inner.in_flight_download_begins.clear();
            inner.pending_download_progress.clear();
            let incomplete_guids: Vec<String> = inner
                .live_downloads
                .iter()
                .filter(|(_, d)| !d.completed || d.cancelled)
                .map(|(k, _)| k.clone())
                .collect();
            let extracted = incomplete_guids
                .into_iter()
                .filter_map(|g| inner.live_downloads.remove(&g))
                .collect();
            (extracted, inner.staging_dir.clone())
        };
        for dl in drained {
            unlink_safe_staging_file(&dl.part_path, &[stage_root.as_path()]);
            if !dl.cancelled {
                self.shared.inner.lock().emit(CaptureEvent::BrowserStreamFailed {
                    guid: dl.guid,
                    error: "Capture browser window closed before download finished".into(),
                });
            }
        }
        self.terminate_proc(Some(disconnected_cdp)).await;
    }

    pub(super) async fn kill_popup_target(&self, tid: &str) {
        let (cdp, primary_tid, primary_sid, can_activate) = {
            let mut inner = self.shared.inner.lock();
            inner.allowed_page_targets.remove(tid);
            inner.allowed_target_sessions.remove(tid);
            inner.sub_target_eval_failures.remove(tid);
            inner.configured_targets.remove(tid);
            inner.grace_popup_targets.remove(tid);
            inner.last_popup_blocked_at = Some(Instant::now());
            inner.stuck_ticks = 0;
            inner.next_poll_interval = Duration::from_millis(450);
            (
                inner.cdp.clone(),
                inner.primary_target_id.clone(),
                inner.primary_session_id.clone(),
                !(inner.window_hidden || inner.window_minimized || inner.headless_mode),
            )
        };
        let Some(client) = cdp else { return };
        if client.is_closed() {
            return;
        }
        let _ = client.target_close_target(tid);
        if !primary_tid.is_empty() && can_activate {
            let _ = client.target_activate_target(&primary_tid);
        }
        if !primary_sid.is_empty() {
            let c = client.clone();
            let sid = primary_sid;
            tokio::spawn(async move {
                let _ = c
                    .eval_isolated(
                        &sid,
                        "try { window.__aetherPopupBlockedAt = Date.now(); } catch (_) {}",
                        DEFAULT_ISOLATED_WORLD_NAME,
                        false,
                        Duration::from_millis(1200),
                    )
                    .await;
            });
        }
    }

    fn spawn_grace_popup_reap_timer(&self, tid_s: String, cur_seq: u64) {
        self.spawn_grace_popup_reap_timer_with_delay(tid_s, cur_seq, Duration::from_secs(6));
    }

    fn spawn_grace_popup_reap_timer_with_delay(
        &self,
        tid_s: String,
        cur_seq: u64,
        delay: Duration,
    ) {
        let mgr = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let should_kill = {
                let mut inner = mgr.shared.inner.lock();
                if inner.shut_down
                    || inner.session_seq != cur_seq
                    || inner.preintercept_claimed
                    || inner.primary_target_id == tid_s
                    || inner.allowed_page_targets.contains(&tid_s)
                    || !inner.grace_popup_targets.contains_key(&tid_s)
                    || inner
                        .live_downloads
                        .values()
                        .any(|d| d.session_seq == cur_seq)
                {
                    inner.grace_popup_targets.remove(&tid_s);
                    false
                } else {
                    true
                }
            };
            if should_kill {
                mgr.kill_popup_target(&tid_s).await;
            }
        });
    }

    pub(super) async fn on_target_attached(&self, params: &Value) {
        let sid = params
            .get("sessionId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let Some(tinfo) = params.get("targetInfo").and_then(|v| v.as_object()) else {
            return;
        };
        if tinfo.get("type").and_then(|v| v.as_str()) != Some("page") || sid.is_empty() {
            return;
        }
        let tid = tinfo.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
        let turl = tinfo.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if tid.is_empty() || is_internal_browser_url(turl) {
            return;
        }
        let turl_low = turl.trim().to_ascii_lowercase();
        let (kill_it, cfg_cdp, do_cfg, do_hide, spawn_reap, cur_seq) = {
            let mut inner = self.shared.inner.lock();
            if tid == inner.primary_target_id {
                inner.primary_session_id = sid.to_string();
                inner.grace_popup_targets.remove(tid);
                inner.sub_target_eval_failures.remove(tid);
                (false, None, false, false, false, 0)
            } else {
                let orig = inner.context.orig_url.clone();
                let is_unwrap_magnet = inner.unwrap_mode && turl_low.starts_with("magnet:");
                let is_blank = is_blank_target_url(&turl_low);
                let bad = turl_low.starts_with("data:")
                    || turl_low.starts_with("blob:")
                    || turl_low.starts_with("javascript:")
                    || (!is_unwrap_magnet
                        && !is_blank
                        && is_blocked_internal_capture_target(turl, &orig));
                let is_explicit_allowed = !is_blank
                    && !is_ad_or_tracker_url(turl)
                    && is_allowed_capture_navigation(turl, &orig);
                let in_grace = !bad && inner.grace_popup_targets.contains_key(tid);
                let already_allowed = inner.allowed_page_targets.contains(tid) && !in_grace;
                // Only promote into `allowed_page_targets` / `allowed_target_sessions` once an
                // explicit non-blank allowed URL is reported (or attach completes for a target
                // already explicitly promoted and not demoted into grace).
                let ok = !bad && (is_explicit_allowed || (already_allowed && is_blank));
                if bad {
                    (true, None, false, false, false, 0)
                } else if ok {
                    let was_grace = inner.grace_popup_targets.remove(tid).is_some();
                    inner.allowed_page_targets.insert(tid.to_string());
                    inner
                        .allowed_target_sessions
                        .insert(tid.to_string(), sid.to_string());
                    let hide = inner.window_hidden;
                    let need_cfg = inner.configured_targets.insert(tid.to_string()) || was_grace;
                    let c = if need_cfg || hide {
                        inner.cdp.clone()
                    } else {
                        None
                    };
                    (false, c, need_cfg, hide, false, 0)
                } else if is_blank || in_grace {
                    // Route brand-new blank non-primary targets through `grace_popup_targets`
                    // (never `allowed_page_targets` / `allowed_target_sessions`), and never
                    // re-promote a target already demoted into `grace_popup_targets`.
                    // In `unwrap_mode`, skip `grace_popup_targets` so intermediate shortener
                    // HTML pages are never reaped while still staying out of `allowed_*`.
                    let do_reap = if !inner.unwrap_mode {
                        let already_grace = inner.grace_popup_targets.contains_key(tid);
                        if !already_grace {
                            inner
                                .grace_popup_targets
                                .insert(tid.to_string(), Instant::now() + Duration::from_secs(6));
                        }
                        !already_grace
                    } else {
                        inner.grace_popup_targets.remove(tid);
                        false
                    };
                    let hide = inner.window_hidden;
                    let need_cfg = !inner.creating_primary_target
                        && (!inner.browser_fetch_enabled || inner.unwrap_mode)
                        && inner.configured_targets.insert(tid.to_string());
                    let c = if need_cfg || hide {
                        inner.cdp.clone()
                    } else {
                        None
                    };
                    (false, c, need_cfg, hide, do_reap, inner.session_seq)
                } else if inner.unwrap_mode && !is_ad_or_tracker_url(turl) {
                    inner.allowed_page_targets.remove(tid);
                    inner.allowed_target_sessions.remove(tid);
                    inner.sub_target_eval_failures.remove(tid);
                    inner.grace_popup_targets.remove(tid);
                    let hide = inner.window_hidden;
                    let need_cfg = inner.configured_targets.insert(tid.to_string());
                    let c = if need_cfg || hide {
                        inner.cdp.clone()
                    } else {
                        None
                    };
                    (false, c, need_cfg, hide, false, 0)
                } else {
                    inner.allowed_page_targets.remove(tid);
                    inner.allowed_target_sessions.remove(tid);
                    inner.sub_target_eval_failures.remove(tid);
                    (false, None, false, false, false, 0)
                }
            }
        };
        if kill_it {
            self.kill_popup_target(tid).await;
            return;
        }
        if spawn_reap {
            self.spawn_grace_popup_reap_timer(tid.to_string(), cur_seq);
        }
        if let Some(client) = cfg_cdp {
            let mgr = self.clone();
            let tid_s = tid.to_string();
            let sid_s = sid.to_string();
            tokio::spawn(async move {
                if do_cfg {
                    mgr.configure_target_session(&client, &sid_s).await;
                }
                if do_hide {
                    mgr.hide_window_offscreen(&client, &tid_s).await;
                }
            });
        }
    }

    pub(super) fn on_target_detached(&self, params: &Value) {
        let sid = params
            .get("sessionId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let tid = params
            .get("targetId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let cdp = {
            let mut inner = self.shared.inner.lock();
            if (!sid.is_empty() && sid == inner.primary_session_id)
                || (!tid.is_empty() && tid == inner.primary_target_id)
            {
                inner.primary_session_id.clear();
            }
            let detached_tids: Vec<String> = inner
                .allowed_target_sessions
                .iter()
                .filter(|(k, v)| k.as_str() == tid || (!sid.is_empty() && v.as_str() == sid))
                .map(|(k, _)| k.clone())
                .collect();
            for dt in detached_tids {
                inner.allowed_target_sessions.remove(&dt);
                inner.sub_target_eval_failures.remove(&dt);
            }
            if !tid.is_empty() {
                inner.sub_target_eval_failures.remove(tid);
            }
            inner.cdp.clone()
        };
        if let Some(client) = cdp
            && !sid.is_empty()
        {
            client.clear_isolated_world_cache(Some(sid));
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) async fn on_target_changed(&self, params: &Value) {
        self.on_target_changed_inner(params, None).await;
    }

    async fn on_target_changed_inner(
        &self,
        params: &Value,
        slow_sem: Option<&Arc<Semaphore>>,
    ) {
        let Some(tinfo) = params.get("targetInfo").and_then(|v| v.as_object()) else {
            return;
        };
        if tinfo.get("type").and_then(|v| v.as_str()) != Some("page") {
            return;
        }
        let tid = tinfo.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
        let turl = tinfo.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if tid.is_empty() || is_internal_browser_url(turl) {
            return;
        }

        let turl_low = turl.trim().to_ascii_lowercase();
        let (need_bind, is_primary, orig_url, unwrap) = {
            let mut inner = self.shared.inner.lock();
            let orig_url = inner.context.orig_url.clone();
            let dangerous_or_untrusted_adopt = !is_blank_target_url(&turl_low)
                && (turl_low.starts_with("data:")
                    || turl_low.starts_with("blob:")
                    || turl_low.starts_with("javascript:")
                    || is_blocked_internal_capture_target(turl, &orig_url)
                    || is_ad_or_tracker_url(turl));
            let nb = if !inner.creating_primary_target
                && inner.primary_target_id.is_empty()
                && !dangerous_or_untrusted_adopt
            {
                inner.primary_target_id = tid.to_string();
                inner.grace_popup_targets.remove(tid);
                inner.sub_target_eval_failures.remove(tid);
                true
            } else {
                false
            };
            (
                nb,
                tid == inner.primary_target_id,
                orig_url,
                inner.unwrap_mode,
            )
        };
        if need_bind {
            let mgr = self.clone();
            let tid_s = tid.to_string();
            tokio::spawn(async move {
                let should_bind = {
                    let inner = mgr.shared.inner.lock();
                    !inner.creating_primary_target
                        && inner.primary_target_id == tid_s
                        && inner.primary_session_id.is_empty()
                        && inner.primary_binding_target.as_deref() != Some(tid_s.as_str())
                };
                if should_bind {
                    mgr.bind_primary_target(&tid_s).await;
                }
            });
        }

        if !is_primary {
            if !is_blank_target_url(&turl_low) {
                if unwrap && turl_low.starts_with("magnet:") {
                    self.dispatch_finish_unwrap(turl, slow_sem).await;
                    return;
                }
                if turl_low.starts_with("data:")
                    || turl_low.starts_with("blob:")
                    || turl_low.starts_with("javascript:")
                    || is_blocked_internal_capture_target(turl, &orig_url)
                {
                    self.kill_popup_target(tid).await;
                    return;
                }
                if unwrap
                    && !is_ad_or_tracker_url(turl)
                    && !is_ad_shortener_url(turl)
                    && (is_known_file_host(turl) || is_direct_binary_extension(turl))
                {
                    self.dispatch_finish_unwrap(turl, slow_sem).await;
                    return;
                }
                let allow_cdn_popup = !is_ad_or_tracker_url(turl)
                    && (is_preintercept_download_url(turl, &orig_url, "", false, "GET", "", "")
                        || is_direct_binary_extension(turl));
                if is_ad_or_tracker_url(turl) {
                    self.kill_popup_target(tid).await;
                } else if is_allowed_capture_navigation(turl, &orig_url) {
                    let need_bind_allowed = {
                        let mut inner = self.shared.inner.lock();
                        let was_grace = inner.grace_popup_targets.remove(tid).is_some();
                        inner.allowed_page_targets.insert(tid.to_string());
                        inner.configured_targets.insert(tid.to_string())
                            || was_grace
                            || !inner.allowed_target_sessions.contains_key(tid)
                    };
                    if need_bind_allowed {
                        let mgr = self.clone();
                        let tid_s = tid.to_string();
                        tokio::spawn(async move {
                            mgr.bind_allowed_target(&tid_s).await;
                        });
                    }
                } else if !unwrap {
                    // Route third-party `allow_cdn_popup` targets AND recent-click third-party
                    // redirect popups strictly through `grace_popup_targets` (NEVER into
                    // `allowed_page_targets` or `allowed_target_sessions`) so HTML-serving
                    // third-party `.zip`/`.exe` popups are reaped immediately, Flow Assistant
                    // never adopts untrusted domains, and `is_subframe` /
                    // `is_allowed_subframe_download` cannot be bypassed.
                    let (in_grace, spawn_reap, need_bind_sub, cur_seq) = {
                        let mut inner = self.shared.inner.lock();
                        let now = Instant::now();
                        let last_act = inner.last_click_at.max(inner.last_post_at);
                        let grace = allow_cdn_popup
                            || last_act
                                .map(|t| now.saturating_duration_since(t) <= Duration::from_secs(6))
                                .unwrap_or(false);
                        let already = inner.grace_popup_targets.contains_key(tid);
                        if grace {
                            inner.allowed_page_targets.remove(tid);
                            inner.allowed_target_sessions.remove(tid);
                            inner.sub_target_eval_failures.remove(tid);
                            if !already {
                                inner
                                    .grace_popup_targets
                                    .insert(tid.to_string(), now + Duration::from_secs(6));
                            }
                        }
                        let nb_sub = grace
                            && !inner.browser_fetch_enabled
                            && inner.configured_targets.insert(tid.to_string());
                        (grace, grace && !already, nb_sub, inner.session_seq)
                    };
                    if in_grace {
                        if spawn_reap {
                            self.spawn_grace_popup_reap_timer(tid.to_string(), cur_seq);
                        }
                        if need_bind_sub {
                            let mgr = self.clone();
                            let tid_s = tid.to_string();
                            tokio::spawn(async move {
                                mgr.bind_allowed_target(&tid_s).await;
                            });
                        }
                    } else {
                        self.kill_popup_target(tid).await;
                    }
                } else {
                    // In unwrap mode, allow intermediate third-party link-shortener tabs without
                    // elevating them into `allowed_page_targets` / `allowed_target_sessions`,
                    // while always configuring ad-blocking, overlay guards, unwrap flag, and UA.
                    let need_bind_unwrap = {
                        let mut inner = self.shared.inner.lock();
                        inner.allowed_page_targets.remove(tid);
                        inner.allowed_target_sessions.remove(tid);
                        inner.sub_target_eval_failures.remove(tid);
                        inner.grace_popup_targets.remove(tid);
                        inner.configured_targets.insert(tid.to_string())
                    };
                    if need_bind_unwrap {
                        let mgr = self.clone();
                        let tid_s = tid.to_string();
                        tokio::spawn(async move {
                            mgr.bind_allowed_target(&tid_s).await;
                        });
                    }
                }
            } else {
                // Brand-new blank / `about:blank` non-primary target: route strictly through
                // `grace_popup_targets` (where `is_subframe(tid) == true`, not polled by Flow
                // Assistant) and promote only once an explicit non-blank allowed URL arrives.
                let (spawn_reap, need_bind_sub, cur_seq) = {
                    let mut inner = self.shared.inner.lock();
                    if inner.allowed_page_targets.contains(tid) {
                        let nb = inner.configured_targets.insert(tid.to_string())
                            || !inner.allowed_target_sessions.contains_key(tid);
                        (false, nb, inner.session_seq)
                    } else {
                        let do_reap = if !inner.unwrap_mode {
                            let already = inner.grace_popup_targets.contains_key(tid);
                            if !already {
                                inner.grace_popup_targets.insert(
                                    tid.to_string(),
                                    Instant::now() + Duration::from_secs(6),
                                );
                            }
                            !already
                        } else {
                            inner.grace_popup_targets.remove(tid);
                            false
                        };
                        let nb_sub = !inner.creating_primary_target
                            && (!inner.browser_fetch_enabled || inner.unwrap_mode)
                            && inner.configured_targets.insert(tid.to_string());
                        (do_reap, nb_sub, inner.session_seq)
                    }
                };
                if spawn_reap {
                    self.spawn_grace_popup_reap_timer(tid.to_string(), cur_seq);
                }
                if need_bind_sub {
                    let mgr = self.clone();
                    let tid_s = tid.to_string();
                    tokio::spawn(async move {
                        mgr.bind_allowed_target(&tid_s).await;
                    });
                }
            }
            return;
        }

        if !turl.is_empty() {
            if validate_capture_target_url(&orig_url, turl).is_ok() {
                self.shared.inner.lock().current_url = turl.to_string();
            }
            if unwrap
                && !turl_low.starts_with("about:")
                && !turl_low.starts_with("data:")
                && !turl_low.starts_with("blob:")
                && (turl_low.starts_with("magnet:")
                    || (!is_ad_or_tracker_url(turl)
                        && !is_blocked_internal_capture_target(turl, &orig_url)
                        && !is_ad_shortener_url(turl)
                        && (is_known_file_host(turl) || is_direct_binary_extension(turl))))
            {
                self.dispatch_finish_unwrap(turl, slow_sem).await;
            }
        }
    }

    async fn dispatch_finish_unwrap(&self, final_url: &str, slow_sem: Option<&Arc<Semaphore>>) {
        if let Some(sem) = slow_sem {
            let mgr = self.clone();
            let url_owned = final_url.to_string();
            let sem_owned = Arc::clone(sem);
            tokio::spawn(async move {
                let _permit = sem_owned.acquire_owned().await.ok();
                mgr.finish_unwrap(&url_owned).await;
            });
        } else {
            self.finish_unwrap(final_url).await;
        }
    }

    pub(super) async fn finish_unwrap(&self, final_url: &str) {
        let trimmed = final_url.trim();
        if trimmed.is_empty() {
            return;
        }
        let is_magnet = trimmed
            .as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"magnet:"));
        let seq = {
            let mut inner = self.shared.inner.lock();
            if inner.shut_down {
                return;
            }
            if !is_magnet && is_blocked_internal_capture_target(trimmed, &inner.context.orig_url) {
                return;
            }
            inner.unwrap_mode = false;
            inner.session_seq
        };
        self.export_cookies_persist().await;
        let still_active = {
            let inner = self.shared.inner.lock();
            if !inner.shut_down && inner.session_seq == seq {
                inner.emit(CaptureEvent::UnwrappedUrl {
                    url: final_url.to_string(),
                });
                true
            } else {
                false
            }
        };
        if !still_active {
            return;
        }
        self.emit_activity(false, "idle", "", 0, 0, Some(false));
        self.close_internal(false, true, Some(seq)).await;
    }

    pub(super) async fn on_target_destroyed(&self, params: &Value) {
        let tid = params
            .get("targetId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let (cdp, evict_sids, should_close, seq) = {
            let mut inner = self.shared.inner.lock();
            inner.allowed_page_targets.remove(tid);
            inner.configured_targets.remove(tid);
            inner.grace_popup_targets.remove(tid);
            inner.sub_target_eval_failures.remove(tid);
            let old_sid = inner.allowed_target_sessions.remove(tid);
            let mut evict = Vec::new();
            if let Some(s) = old_sid {
                inner.unwrap_flag_script_ids.remove(&s);
                inner.guard_script_ids.remove(&s);
                evict.push(s);
            }
            let is_primary = !tid.is_empty() && tid == inner.primary_target_id;
            let mut promoted = false;
            if is_primary {
                if !inner.primary_session_id.is_empty() {
                    let ps = inner.primary_session_id.clone();
                    inner.unwrap_flag_script_ids.remove(&ps);
                    inner.guard_script_ids.remove(&ps);
                    evict.push(ps);
                }
                if let Some((pt, ps)) = inner
                    .allowed_target_sessions
                    .iter()
                    .next()
                    .map(|(k, v)| (k.clone(), v.clone()))
                {
                    inner.primary_target_id = pt.clone();
                    inner.primary_session_id = ps;
                    inner.allowed_page_targets.insert(pt.clone());
                    inner.visited_primary_targets.insert(pt.clone());
                    inner.grace_popup_targets.remove(&pt);
                    promoted = true;
                } else if let Some(pt) = inner.allowed_page_targets.iter().next().cloned() {
                    inner.primary_target_id = pt.clone();
                    inner.primary_session_id.clear();
                    inner.visited_primary_targets.insert(pt.clone());
                    inner.grace_popup_targets.remove(&pt);
                    promoted = true;
                } else {
                    inner.primary_target_id.clear();
                    inner.primary_session_id.clear();
                }
            }
            let close_it = is_primary && !promoted && !inner.has_active_stream();
            (inner.cdp.clone(), evict, close_it, inner.session_seq)
        };
        if let Some(client) = cdp {
            for s in evict_sids {
                client.clear_isolated_world_cache(Some(&s));
            }
        }
        if should_close {
            self.emit_activity(false, "idle", "", 0, 0, Some(false));
            let mgr = self.clone();
            tokio::spawn(async move {
                mgr.close_internal(false, false, Some(seq)).await;
            });
        }
    }

    pub(super) fn on_fetch_auth_required(&self, params: &Value, fetch_sid: Option<&str>) {
        let req_id = params
            .get("requestId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if req_id.is_empty() {
            return;
        }
        let challenge = params.get("authChallenge");
        let source = challenge
            .and_then(|c| c.get("source"))
            .or_else(|| params.get("source"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let is_proxy = source.eq_ignore_ascii_case("proxy")
            || challenge
                .and_then(|c| c.get("isProxy"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            || params
                .get("isProxy")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

        let (cdp, auth_resp) = {
            let mut inner = self.shared.inner.lock();
            let has_creds = !inner.proxy_auth.0.is_empty() || !inner.proxy_auth.1.is_empty();
            let resp = if !is_proxy {
                json!({ "response": "Default" })
            } else if has_creds && !inner.proxy_auth_attempted.contains(req_id) {
                inner.proxy_auth_attempted.insert(req_id.to_string());
                json!({
                    "response": "ProvideCredentials",
                    "username": inner.proxy_auth.0,
                    "password": inner.proxy_auth.1,
                })
            } else {
                json!({ "response": "CancelAuth" })
            };
            (inner.cdp.clone(), resp)
        };
        if let Some(client) = cdp {
            let _ = client.fetch_continue_with_auth(req_id, auth_resp, fetch_sid);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) async fn on_fetch_request_paused(&self, params: &Value, fetch_sid: Option<&str>) {
        self.on_fetch_request_paused_inner(params, fetch_sid, None)
            .await;
    }

    async fn on_fetch_request_paused_inner(
        &self,
        params: &Value,
        fetch_sid: Option<&str>,
        slow_sem: Option<&Arc<Semaphore>>,
    ) {
        let req_id = params
            .get("requestId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if req_id.is_empty() {
            return;
        }
        let req_obj = params.get("request");
        let url = req_obj
            .and_then(|r| r.get("url"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let http_method = req_obj
            .and_then(|r| r.get("method"))
            .and_then(|v| v.as_str())
            .unwrap_or("GET");
        let res_type = params
            .get("resourceType")
            .and_then(|v| v.as_str())
            .unwrap_or("Document");
        let frame_id = params.get("frameId").and_then(|v| v.as_str()).unwrap_or("");
        let redir_id = params
            .get("redirectedRequestId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let is_redirect = !redir_id.is_empty();
        let has_resp_err = params.get("responseErrorReason").is_some()
            && !params.get("responseErrorReason").unwrap().is_null();
        let resp_status = params
            .get("responseStatusCode")
            .and_then(|v| v.as_u64())
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(0);
        let is_response_stage = params.get("responseStatusCode").is_some()
            || params.get("responseHeaders").is_some()
            || has_resp_err;

        // Handle unwrap-mode magnet: navigations BEFORE the SSRF guard rejects non-http(s) schemes
        {
            let (cdp_chk, orig_chk, unwrap_chk) = {
                let inner = self.shared.inner.lock();
                (
                    inner.cdp.clone(),
                    inner.context.orig_url.clone(),
                    inner.unwrap_mode,
                )
            };
            let trimmed_url = url.trim();
            let is_magnet = trimmed_url
                .as_bytes()
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"magnet:"));
            if unwrap_chk && is_magnet && res_type != "Ping" {
                if let Some(client) = cdp_chk {
                    let _ = client.fetch_fail_request(req_id, "Aborted", fetch_sid).await;
                }
                self.dispatch_finish_unwrap(trimmed_url, slow_sem).await;
                return;
            }
            // Active SSRF guard: abort internal/loopback requests from non-internal capture origins
            let url_low = trimmed_url.to_ascii_lowercase();
            let is_safe_blank = res_type != "Ping"
                && (url_low == "about:blank" || url_low.starts_with("about:srcdoc"));
            if !trimmed_url.is_empty()
                && !is_safe_blank
                && is_blocked_internal_capture_target(trimmed_url, &orig_chk)
            {
                if let Some(client) = cdp_chk {
                    if slow_sem.is_some() {
                        let req_id_s = req_id.to_string();
                        let fsid_s = fetch_sid.map(str::to_string);
                        tokio::spawn(async move {
                            let _ = client
                                .fetch_fail_request(&req_id_s, "Aborted", fsid_s.as_deref())
                                .await;
                        });
                    } else {
                        let _ = client.fetch_fail_request(req_id, "Aborted", fetch_sid).await;
                    }
                }
                return;
            }
        }

        // Hyperlink audit pings (`resourceType == "Ping"`): SSRF guard above already rejected
        // internal/non-http(s) targets; also block ad/tracker ping beacons, then continue
        // immediately without mutating POST/navigation state or triggering download capture.
        if res_type == "Ping" {
            let cdp = self.shared.inner.lock().cdp.clone();
            if let Some(client) = cdp {
                let trimmed = url.trim();
                if !trimmed.is_empty() && is_ad_or_tracker_url(trimmed) {
                    if slow_sem.is_some() {
                        let req_id_s = req_id.to_string();
                        let fsid_s = fetch_sid.map(str::to_string);
                        tokio::spawn(async move {
                            let _ = client
                                .fetch_fail_request(&req_id_s, "Aborted", fsid_s.as_deref())
                                .await;
                        });
                    } else {
                        let _ = client.fetch_fail_request(req_id, "Aborted", fetch_sid).await;
                    }
                } else {
                    let _ = client.fetch_continue_request(req_id, fetch_sid);
                }
            }
            return;
        }

        // Subresources (`Fetch`, `XHR`, `Image`, `Script`, `WebSocket`, etc.) are ONLY intercepted
        // by our resource-type-agnostic internal/metadata/non-HTTP SSRF patterns. Any subresource
        // that passed the SSRF check above (e.g. a loopback session targeting its own loopback
        // subresources, or a public `172.67.*` IP) continues immediately without touching download state.
        if !matches!(res_type, "Document" | "Other") {
            let cdp = self.shared.inner.lock().cdp.clone();
            if let Some(client) = cdp {
                if is_response_stage && !has_resp_err {
                    let _ = client.fetch_continue_response(req_id, fetch_sid);
                } else {
                    let _ = client.fetch_continue_request(req_id, fetch_sid);
                }
            }
            return;
        }

        // Fast pass-through for static sub-resources (`resourceType == "Other"`)
        if res_type == "Other"
            && !is_response_stage
            && let Ok(parsed) = Url::parse(url)
        {
            let p_low = parsed.path().to_ascii_lowercase();
            if [
                ".ico",
                ".png",
                ".jpg",
                ".jpeg",
                ".gif",
                ".webp",
                ".svg",
                ".css",
                ".js",
                ".mjs",
                ".json",
                ".webmanifest",
                ".map",
                ".woff",
                ".woff2",
                ".ttf",
                ".otf",
            ]
            .iter()
            .any(|ext| p_low.ends_with(ext))
            {
                let cdp = self.shared.inner.lock().cdp.clone();
                if let Some(client) = cdp {
                    let _ = client.fetch_continue_request(req_id, fetch_sid);
                }
                return;
            }
        }

        let mut req_headers = HashMap::new();
        if let Some(hmap) = req_obj
            .and_then(|r| r.get("headers"))
            .and_then(|v| v.as_object())
        {
            for (k, v) in hmap {
                if let Some(sv) = v.as_str() {
                    req_headers.insert(k.clone(), sv.to_string());
                }
            }
        }

        let mut resp_headers = HashMap::new();
        if let Some(harr) = params.get("responseHeaders").and_then(|v| v.as_array()) {
            for entry in harr {
                let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let val = entry.get("value").and_then(|v| v.as_str()).unwrap_or("");
                if !name.is_empty() {
                    resp_headers.insert(name.to_ascii_lowercase(), val.to_string());
                }
            }
        }

        let (
            cdp,
            intercept,
            abort_fetch,
            reap_grace_tid,
            resp_meta,
            snap_ctx,
            snap_cur_url,
            snap_ua,
            snap_seq,
            snap_cancel_gen,
        ) = {
            let mut inner = self.shared.inner.lock();
            if http_method.eq_ignore_ascii_case("POST") {
                inner.last_post_at = Some(Instant::now());
            }
            if !url.is_empty() && !req_headers.is_empty() {
                for (hk, hv) in &req_headers {
                    if hk.eq_ignore_ascii_case("accept-language") && !hv.trim().is_empty() {
                        inner.accept_language = hv.trim().to_string();
                        break;
                    }
                }
                inner
                    .recent_req_headers
                    .insert(url.to_string(), req_headers.clone());
            }
            let (prev_method, prev_url) = if !redir_id.is_empty() {
                inner
                    .recent_requests
                    .get(redir_id)
                    .cloned()
                    .unwrap_or_default()
            } else {
                (String::new(), String::new())
            };
            inner.recent_requests.insert(
                req_id.to_string(),
                (http_method.to_ascii_uppercase(), url.to_string()),
            );

            let orig_url = inner.context.orig_url.clone();
            let cur_url = if inner.current_url.is_empty() {
                orig_url.clone()
            } else {
                inner.current_url.clone()
            };
            let is_subframe = inner.is_subframe(frame_id);
            let bypassed = inner.skip_preintercept || is_preintercept_bypassed(url);

            let mut abort_f = false;
            let mut reap_tid = String::new();
            let mut rmeta: Option<CdpResponseClassification> = None;

            let do_intercept = if has_resp_err {
                false
            } else if is_response_stage {
                let cls = classify_cdp_response_download(
                    url,
                    resp_status,
                    &resp_headers,
                    http_method,
                    &orig_url,
                );
                let cdisp = resp_headers
                    .get("content-disposition")
                    .map(String::as_str)
                    .unwrap_or("");
                let ctype = resp_headers
                    .get("content-type")
                    .map(String::as_str)
                    .unwrap_or("");
                let sub_ok = !is_subframe
                    || is_allowed_subframe_download(&orig_url, url, cdisp, ctype);
                if cls.is_download && !sub_ok && !inner.unwrap_mode {
                    abort_f = true;
                }
                let ok_int = !inner.unwrap_mode
                    && !bypassed
                    && !inner.preintercept_claimed
                    && cls.is_download
                    && sub_ok;
                let url_low = url.trim().to_ascii_lowercase();
                let is_allowed_html_nav =
                    !is_blank_target_url(&url_low) && is_allowed_capture_navigation(url, &orig_url);
                if !ok_int
                    && !is_allowed_html_nav
                    && !inner.unwrap_mode
                    && !frame_id.is_empty()
                    && !inner.primary_target_id.is_empty()
                    && frame_id != inner.primary_target_id
                    && !inner.allowed_page_targets.contains(frame_id)
                    && inner.grace_popup_targets.contains_key(frame_id)
                    && !matches!(resp_status, 301 | 302 | 303 | 307 | 308)
                    && ctype.to_ascii_lowercase().contains("html")
                {
                    reap_tid = frame_id.to_string();
                }
                rmeta = Some(cls);
                ok_int
            } else {
                let is_pre_dl = is_preintercept_download_url(
                    url,
                    &orig_url,
                    &cur_url,
                    is_redirect,
                    http_method,
                    &prev_method,
                    &prev_url,
                );
                let sub_ok = !is_subframe || is_allowed_subframe_download(&orig_url, url, "", "");
                !inner.unwrap_mode
                    && !bypassed
                    && !inner.preintercept_claimed
                    && is_pre_dl
                    && sub_ok
            };

            if do_intercept {
                inner.preintercept_claimed = true;
                inner.flow_stop.notify_waiters();
            }

            (
                inner.cdp.clone(),
                do_intercept,
                abort_f,
                reap_tid,
                rmeta,
                inner.context.clone(),
                cur_url,
                inner.user_agent.clone(),
                inner.session_seq,
                inner.cancel_gen,
            )
        };

        let Some(client) = cdp else { return };
        if client.is_closed() {
            return;
        }

        if intercept {
            self.emit_activity(true, "streaming", url, 0, 0, None);
            let mgr = self.clone();
            let final_url = url.to_string();
            let req_id_s = req_id.to_string();
            let fsid_s = fetch_sid.map(str::to_string);
            tokio::spawn(async move {
                mgr.handle_preintercept_download(
                    final_url,
                    req_headers,
                    snap_ctx,
                    snap_cur_url,
                    snap_ua,
                    snap_seq,
                    snap_cancel_gen,
                    req_id_s,
                    is_response_stage,
                    resp_meta,
                    fsid_s,
                )
                .await;
            });
        } else {
            if abort_fetch {
                if slow_sem.is_some() {
                    let req_id_s = req_id.to_string();
                    let fsid_s = fetch_sid.map(str::to_string);
                    tokio::spawn(async move {
                        let _ = client
                            .fetch_fail_request(&req_id_s, "Aborted", fsid_s.as_deref())
                            .await;
                    });
                } else {
                    let _ = client.fetch_fail_request(req_id, "Aborted", fetch_sid).await;
                }
            } else if is_response_stage && !has_resp_err {
                if matches!(resp_status, 301 | 302 | 303 | 307 | 308) {
                    let _ = client.fetch_continue_request(req_id, fetch_sid);
                } else {
                    let _ = client.fetch_continue_response(req_id, fetch_sid);
                }
            } else {
                let _ = client.fetch_continue_request(req_id, fetch_sid);
            }
            if !reap_grace_tid.is_empty() {
                self.kill_popup_target(&reap_grace_tid).await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_preintercept_download(
        &self,
        final_url: String,
        req_headers: HashMap<String, String>,
        ctx: SessionContext,
        cur_page_url: String,
        ua: String,
        cur_seq: u64,
        init_cancel_gen: u64,
        request_id: String,
        is_response_stage: bool,
        response_meta: Option<CdpResponseClassification>,
        fetch_sid: Option<String>,
    ) {
        let exported = self.export_cookies_persist().await;
        let cookie_hdr = cookie_header_for_url(&exported, &final_url);
        let orig_url = if ctx.orig_url.is_empty() {
            final_url.clone()
        } else {
            ctx.orig_url.clone()
        };
        let referer = if cur_page_url.is_empty() {
            orig_url.clone()
        } else {
            cur_page_url.clone()
        };
        let fallback_lang = self.shared.inner.lock().accept_language.clone();
        let headers =
            build_capture_request_headers(&req_headers, &ua, &referer, &cookie_hdr, &fallback_lang);

        let resp_clen = response_meta.as_ref().map(|m| m.content_length).unwrap_or(0);
        let resp_range = response_meta
            .as_ref()
            .map(|m| m.supports_range)
            .unwrap_or(false);
        let resp_confirmed_dl = response_meta
            .as_ref()
            .map(|m| {
                m.is_download
                    || m.supports_range
                    || m.content_length > 0
                    || !m.filename.is_empty()
            })
            .unwrap_or(false);
        let filename = response_meta
            .as_ref()
            .filter(|m| !m.filename.is_empty())
            .map(|m| m.filename.clone())
            .unwrap_or_else(|| guess_preintercept_filename(&final_url, &orig_url));
        let host_key = {
            let k = host_key_from_url(&orig_url);
            if k.is_empty() {
                host_key_from_url(&final_url)
            } else {
                k
            }
        };

        // Strict single-connection host on Response stage: resume browser stream immediately
        if is_response_stage
            && should_keep_browser_stream(&orig_url, &final_url, ctx.premium_multi_chunk)
        {
            let (cdp, same_sess, new_stop) = {
                let mut inner = self.shared.inner.lock();
                let same = !inner.shut_down
                    && inner.cancel_gen == init_cancel_gen
                    && inner.session_seq == cur_seq;
                let mut ns = None;
                if same {
                    inner.preintercept_claimed = false;
                    if !inner.has_active_stream() {
                        let stop = Arc::new(Notify::new());
                        inner.flow_stop = stop.clone();
                        inner.next_poll_interval = Duration::from_millis(1500);
                        ns = Some(stop);
                    }
                }
                (inner.cdp.clone(), same, ns)
            };
            if let Some(client) = cdp {
                if same_sess {
                    let _ = client.fetch_continue_response(&request_id, fetch_sid.as_deref());
                } else {
                    let _ = client
                        .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                        .await;
                }
            }
            if let Some(stop) = new_stop {
                self.emit_activity(true, "probing", &referer, 0, 0, None);
                self.spawn_flow_assistant(cur_seq, stop);
            }
            return;
        }

        // Emit live PreInterceptDownload event with verdict oneshot channel
        let (verdict_tx, verdict_rx) = oneshot::channel::<PreInterceptVerdict>();
        let (aborted_or_failed, cdp_for_abort) = {
            let inner = self.shared.inner.lock();
            if inner.shut_down
                || inner.cancel_gen != init_cancel_gen
                || inner.session_seq != cur_seq
            {
                (true, inner.cdp.clone())
            } else if let Some(ref tx) = inner.event_tx {
                let ok = tx
                    .send(CaptureEvent::PreInterceptDownload {
                        url: final_url.clone(),
                        filename: filename.clone(),
                        referer: referer.clone(),
                        user_agent: headers
                            .get("User-Agent")
                            .cloned()
                            .unwrap_or_else(|| ua.clone()),
                        cookie_header: cookie_hdr.clone(),
                        headers: headers.clone(),
                        host_key: host_key.clone(),
                        route_id: ctx.route_id.clone(),
                        verdict_tx,
                    })
                    .is_ok();
                (!ok, if ok { None } else { inner.cdp.clone() })
            } else {
                (true, inner.cdp.clone())
            }
        };

        if aborted_or_failed {
            if let Some(client) = cdp_for_abort {
                let _ = client
                    .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                    .await;
            }
            return;
        }

        let verdict_timeout = if !ctx.proxy_url.trim().is_empty() {
            Duration::from_secs(14)
        } else {
            Duration::from_secs(10)
        };
        let verdict = match tokio::time::timeout(verdict_timeout, verdict_rx).await {
            Ok(Ok(v)) => v,
            // Sender dropped (e.g. caller aborted/panicked) -> NEVER assume Claimed so Chrome
            // does not abort a download that never started in the native HTTP engine!
            Ok(Err(_)) => PreInterceptVerdict::Rejected {
                reason: "verdict_channel_dropped".into(),
            },
            Err(_) => PreInterceptVerdict::Rejected {
                reason: "timeout".into(),
            },
        };

        // Check cancellation/shutdown/supersession raced the verdict wait
        {
            let (cancelled, cdp) = {
                let inner = self.shared.inner.lock();
                (
                    inner.shut_down
                        || inner.cancel_gen != init_cancel_gen
                        || inner.session_seq != cur_seq,
                    inner.cdp.clone(),
                )
            };
            if cancelled {
                if let Some(client) = cdp {
                    let _ = client
                        .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                        .await;
                }
                return;
            }
        }

        // Fileq single-slot contention recovery
        let slot_busy =
            should_treat_preintercept_as_slot_busy(&verdict, is_response_stage, resp_confirmed_dl);

        if slot_busy {
            info!(url = %final_url, "Single-slot contention detected; aborting Chrome Response and retrying natively after 450ms");
            let cdp = self.shared.inner.lock().cdp.clone();
            if let Some(client) = cdp {
                let _ = client
                    .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                    .await;
            }
            tokio::time::sleep(Duration::from_millis(SLOT_RELEASE_WAIT_MS)).await;
            let effective_ua = headers
                .get("User-Agent")
                .cloned()
                .unwrap_or_else(|| ua.clone());
            let (retry_vtx, retry_vrx) = oneshot::channel::<PreInterceptVerdict>();
            let still_ok = {
                let inner = self.shared.inner.lock();
                if !inner.shut_down
                    && inner.cancel_gen == init_cancel_gen
                    && inner.session_seq == cur_seq
                {
                    inner.emit(CaptureEvent::PreInterceptRetry {
                        url: final_url.clone(),
                        filename: filename.clone(),
                        referer: referer.clone(),
                        user_agent: effective_ua.clone(),
                        cookie_header: cookie_hdr.clone(),
                        headers: headers.clone(),
                        host_key: host_key.clone(),
                        route_id: ctx.route_id.clone(),
                        verdict_tx: Some(retry_vtx),
                    });
                    true
                } else {
                    false
                }
            };
            if !still_ok {
                return;
            }
            let retry_verdict = match tokio::time::timeout(verdict_timeout, retry_vrx).await {
                Ok(Ok(v)) => v,
                Ok(Err(_)) => PreInterceptVerdict::Rejected {
                    reason: "retry-receiver-dropped".into(),
                },
                Err(_) => PreInterceptVerdict::Rejected {
                    reason: "retry-verdict-timeout".into(),
                },
            };
            if matches!(retry_verdict, PreInterceptVerdict::Claimed) {
                self.complete_preintercept(
                    cur_seq,
                    CaptureResult {
                        orig_url,
                        final_url,
                        filename,
                        referer,
                        user_agent: effective_ua,
                        cookie_header: cookie_hdr,
                        headers,
                        host_key,
                        route_id: ctx.route_id,
                        content_length: resp_clen,
                        supports_range: resp_range,
                        downloaded_file: None,
                    },
                )
                .await;
            } else {
                let fail_reason = match retry_verdict {
                    PreInterceptVerdict::Rejected { reason }
                    | PreInterceptVerdict::SlotContention { reason } => reason,
                    PreInterceptVerdict::Claimed => unreachable!(),
                };
                warn!(
                    url = %final_url,
                    reason = %fail_reason,
                    "Native single-slot retry did not claim stream; keeping browser open for retry"
                );
                mark_preintercept_bypass(&final_url);
                let new_stop = {
                    let mut inner = self.shared.inner.lock();
                    if inner.session_seq == cur_seq && !inner.shut_down {
                        inner.preintercept_claimed = false;
                        let stop = Arc::new(Notify::new());
                        inner.flow_stop = stop.clone();
                        Some(stop)
                    } else {
                        None
                    }
                };
                if let Some(stop) = new_stop {
                    self.emit_activity(true, "probing", &orig_url, 0, 0, None);
                    self.spawn_flow_assistant(cur_seq, stop);
                }
            }
            return;
        }

        if let PreInterceptVerdict::Rejected { reason }
        | PreInterceptVerdict::SlotContention { reason } = verdict
        {
            debug!(url = %final_url, %reason, "Pre-intercept rejected; marking exact-URL bypass & resuming browser");
            mark_preintercept_bypass(&final_url);
            let (cdp, same_sess, new_stop) = {
                let mut inner = self.shared.inner.lock();
                let same = inner.session_seq == cur_seq && !inner.shut_down;
                let ns = if same {
                    inner.preintercept_claimed = false;
                    let stop = Arc::new(Notify::new());
                    inner.flow_stop = stop.clone();
                    Some(stop)
                } else {
                    None
                };
                (inner.cdp.clone(), same, ns)
            };
            if let Some(client) = cdp {
                if same_sess {
                    if is_response_stage {
                        let _ = client.fetch_continue_response(&request_id, fetch_sid.as_deref());
                    } else {
                        let _ = client.fetch_continue_request(&request_id, fetch_sid.as_deref());
                    }
                } else {
                    let _ = client
                        .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                        .await;
                }
            }
            if let Some(stop) = new_stop {
                self.emit_activity(true, "probing", &orig_url, 0, 0, None);
                self.spawn_flow_assistant(cur_seq, stop);
            }
            return;
        }

        // PreInterceptVerdict::Claimed
        let cdp = self.shared.inner.lock().cdp.clone();
        if let Some(client) = cdp {
            let _ = client
                .fetch_fail_request(&request_id, "Aborted", fetch_sid.as_deref())
                .await;
        }
        let effective_ua = headers
            .get("User-Agent")
            .cloned()
            .unwrap_or_else(|| ua.clone());
        self.complete_preintercept(
            cur_seq,
            CaptureResult {
                orig_url,
                final_url,
                filename,
                referer,
                user_agent: effective_ua,
                cookie_header: cookie_hdr,
                headers,
                host_key,
                route_id: ctx.route_id,
                content_length: resp_clen,
                supports_range: resp_range,
                downloaded_file: None,
            },
        )
        .await;
    }

    pub(super) async fn complete_preintercept(&self, cur_seq: u64, result: CaptureResult) {
        let (same_session, has_other_stream) = {
            let mut inner = self.shared.inner.lock();
            let same = !inner.shut_down && inner.session_seq == cur_seq;
            if !same {
                return;
            }
            inner.emit(CaptureEvent::Completed(result));
            let other = inner.has_active_stream();
            if other {
                inner.preintercept_claimed = false;
            }
            (same, other)
        };
        if same_session {
            self.emit_activity(false, "idle", "", 0, 0, Some(false));
        }
        if has_other_stream {
            if same_session {
                self.minimize_window(Some(cur_seq)).await;
            }
        } else {
            let mgr = self.clone();
            tokio::spawn(async move {
                mgr.close_internal(false, true, Some(cur_seq)).await;
            });
        }
    }

    // -----------------------------------------------------------------------
    // Browser.downloadWillBegin / Browser.downloadProgress Fallback
    // -----------------------------------------------------------------------

    pub(super) async fn on_download_will_begin(&self, params: &Value) {
        let guid = params.get("guid").and_then(|v| v.as_str()).unwrap_or("");
        if guid.is_empty() {
            return;
        }
        let mut inflight_guard =
            ClearInFlightDownloadGuard::new(Arc::clone(&self.shared), guid.to_string());
        let dl_url = params.get("url").and_then(|v| v.as_str()).unwrap_or("");
        let frame_id = params.get("frameId").and_then(|v| v.as_str()).unwrap_or("");
        let sugg = params
            .get("suggestedFilename")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if dl_url.is_empty() {
            return;
        }

        let (orig_chk, is_subframe, cdp_for_cancel, snap_seq, snap_cancel_gen, handoff_cb) = {
            let inner = self.shared.inner.lock();
            (
                inner.context.orig_url.clone(),
                inner.is_subframe(frame_id),
                inner.cdp.clone(),
                inner.session_seq,
                inner.cancel_gen,
                inner.download_handoff_cb.clone(),
            )
        };
        let subframe_blocked =
            is_subframe && !is_allowed_subframe_download(&orig_chk, dl_url, "", "");
        if is_ad_or_tracker_url(dl_url)
            || is_blocked_internal_capture_target(dl_url, &orig_chk)
            || subframe_blocked
        {
            if let Some(client) = cdp_for_cancel {
                let _ = client.browser_cancel_download(guid).await;
            }
            return;
        }

        let exported = self.export_cookies_persist().await;
        let cookie_hdr = cookie_header_for_url(&exported, dl_url);

        // Optional HTTP probe-and-handoff callback (e.g., when Fetch missed a download or
        // `skip_preintercept=true` and `capture_bridge` wants to probe Range support and hand off
        // to the native multi-chunk HTTP engine).
        if let Some(cb) = handoff_cb {
            let probe_info = {
                let inner = self.shared.inner.lock();
                let same_live_cdp = match (&cdp_for_cancel, &inner.cdp) {
                    (Some(orig), Some(cur)) => orig.same_connection(cur) && !cur.is_closed(),
                    (None, None) => true,
                    _ => false,
                };
                if inner.shut_down
                    || inner.session_seq != snap_seq
                    || inner.cancel_gen != snap_cancel_gen
                    || !same_live_cdp
                    || inner.cancelled_download_guids.contains(guid)
                {
                    None
                } else {
                    let orig_url = if inner.context.orig_url.is_empty() {
                        dl_url.to_string()
                    } else {
                        inner.context.orig_url.clone()
                    };
                    let referer = if inner.current_url.is_empty() {
                        orig_url.clone()
                    } else {
                        inner.current_url.clone()
                    };
                    let fname = if !sugg.trim().is_empty() {
                        sanitize_filename(sugg)
                    } else {
                        guess_preintercept_filename(dl_url, &orig_url)
                    };
                    let cached_req_hdrs = inner
                        .recent_req_headers
                        .get(dl_url)
                        .cloned()
                        .unwrap_or_default();
                    let headers = build_capture_request_headers(
                        &cached_req_hdrs,
                        &inner.user_agent,
                        &referer,
                        &cookie_hdr,
                        &inner.accept_language,
                    );
                    let host_key = {
                        let k = host_key_from_url(&orig_url);
                        if k.is_empty() {
                            host_key_from_url(dl_url)
                        } else {
                            k
                        }
                    };
                    Some((
                        PreInterceptInfo {
                            guid: guid.to_string(),
                            session_seq: snap_seq,
                            orig_url,
                            url: dl_url.to_string(),
                            filename: fname,
                            referer,
                            user_agent: headers
                                .get("User-Agent")
                                .cloned()
                                .unwrap_or_else(|| inner.user_agent.clone()),
                            cookie_header: cookie_hdr.clone(),
                            headers,
                            host_key,
                            route_id: inner.context.route_id.clone(),
                            premium_multi_chunk: inner.context.premium_multi_chunk,
                        },
                        inner.staging_dir.clone(),
                    ))
                }
            };

            let Some((info, stage_root)) = probe_info else {
                if let Some(client) = cdp_for_cancel {
                    let _ = client.browser_cancel_download(guid).await;
                }
                return;
            };

            let handed_off = cb(info.clone()).await;
            if handed_off {
                let (still_valid, cdp_cancel, buffered_progress, already_cancelled_for_handoff) = {
                    let mut inner = self.shared.inner.lock();
                    inner.in_flight_download_begins.remove(guid);
                    let buffered = inner
                        .pending_download_progress
                        .remove(guid)
                        .unwrap_or_default();
                    let was_cancelled = inner.cancelled_download_guids.remove(guid);
                    let already_cancelled = inner.handoff_cancelled_guids.remove(guid);
                    let same_live_cdp = match (&cdp_for_cancel, &inner.cdp) {
                        (Some(orig), Some(cur)) => orig.same_connection(cur) && !cur.is_closed(),
                        (None, None) => true,
                        _ => false,
                    };
                    let valid = !was_cancelled
                        && !inner.shut_down
                        && inner.session_seq == snap_seq
                        && inner.cancel_gen == snap_cancel_gen
                        && same_live_cdp;
                    if valid {
                        inner.flow_stop.notify_waiters();
                    }
                    (
                        valid,
                        cdp_for_cancel.clone().or_else(|| inner.cdp.clone()),
                        buffered,
                        already_cancelled,
                    )
                };
                inflight_guard.disarm();
                if !already_cancelled_for_handoff
                    && let Some(client) = cdp_cancel
                {
                    let _ = client.browser_cancel_download(guid).await;
                }
                let part_path = stage_root.join(sanitize_filename(guid));
                unlink_safe_staging_file(&part_path, &[stage_root.as_path()]);
                for ev_params in buffered_progress {
                    if let Some(fp) = ev_params
                        .get("filePath")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        && let Some(safe_fp) =
                            resolve_safe_staging_path(fp, &[stage_root.as_path()])
                    {
                        unlink_safe_staging_file(&safe_fp, &[stage_root.as_path()]);
                    }
                }
                if still_valid {
                    self.complete_preintercept(
                        snap_seq,
                        CaptureResult {
                            orig_url: info.orig_url,
                            final_url: info.url,
                            filename: info.filename,
                            referer: info.referer,
                            user_agent: info.user_agent,
                            cookie_header: info.cookie_header,
                            headers: info.headers,
                            host_key: info.host_key,
                            route_id: info.route_id,
                            content_length: 0,
                            supports_range: true,
                            downloaded_file: None,
                        },
                    )
                    .await;
                }
                return;
            }
        }

        let dl_or_cancel = {
            let mut inner = self.shared.inner.lock();
            inner.in_flight_download_begins.remove(guid);
            let was_handoff_cancelled = inner.handoff_cancelled_guids.remove(guid);
            let buffered_progress = inner
                .pending_download_progress
                .remove(guid)
                .unwrap_or_default();
            let was_cancelled_by_guid = inner.cancelled_download_guids.remove(guid);
            let same_live_cdp = match (&cdp_for_cancel, &inner.cdp) {
                (Some(orig), Some(cur)) => orig.same_connection(cur) && !cur.is_closed(),
                (None, None) => true,
                _ => false,
            };
            if was_cancelled_by_guid
                || was_handoff_cancelled
                || inner.shut_down
                || inner.session_seq != snap_seq
                || inner.cancel_gen != snap_cancel_gen
                || !same_live_cdp
            {
                let mut should_close_after_handoff_cancel = false;
                if was_handoff_cancelled
                    && !was_cancelled_by_guid
                    && !inner.shut_down
                    && inner.session_seq == snap_seq
                    && inner.cancel_gen == snap_cancel_gen
                    && same_live_cdp
                {
                    inner.emit(CaptureEvent::BrowserStreamFailed {
                        guid: guid.to_string(),
                        error: "Browser download cancelled during handoff".into(),
                    });
                    let no_streams = !inner.has_active_stream();
                    if no_streams && inner.last_activity.state == "streaming" {
                        let idle = CaptureActivity::default();
                        inner.last_activity = idle.clone();
                        inner.emit(CaptureEvent::Activity(idle));
                    }
                    should_close_after_handoff_cancel = no_streams && !inner.in_human_gate;
                }
                Err((
                    if was_handoff_cancelled {
                        None
                    } else {
                        cdp_for_cancel.or_else(|| inner.cdp.clone())
                    },
                    buffered_progress,
                    inner.staging_dir.clone(),
                    should_close_after_handoff_cancel,
                ))
            } else {
                inner.flow_stop.notify_waiters();
                let orig_url = if inner.context.orig_url.is_empty() {
                    dl_url.to_string()
                } else {
                    inner.context.orig_url.clone()
                };
                let referer = if inner.current_url.is_empty() {
                    orig_url.clone()
                } else {
                    inner.current_url.clone()
                };
                let fname = if !sugg.trim().is_empty() {
                    sanitize_filename(sugg)
                } else {
                    guess_preintercept_filename(dl_url, &orig_url)
                };
                let cached_req_hdrs = inner
                    .recent_req_headers
                    .get(dl_url)
                    .cloned()
                    .unwrap_or_default();
                let headers = build_capture_request_headers(
                    &cached_req_hdrs,
                    &inner.user_agent,
                    &referer,
                    &cookie_hdr,
                    &inner.accept_language,
                );
                let host_key = {
                    let k = host_key_from_url(&orig_url);
                    if k.is_empty() {
                        host_key_from_url(dl_url)
                    } else {
                        k
                    }
                };
                let part_path = inner.staging_dir.join(sanitize_filename(guid));
                let dl = LiveBrowserDownload {
                    guid: guid.to_string(),
                    orig_url,
                    url: dl_url.to_string(),
                    filename: fname.clone(),
                    headers: headers.clone(),
                    host_key: host_key.clone(),
                    route_id: inner.context.route_id.clone(),
                    part_path,
                    total_bytes: 0,
                    received_bytes: 0,
                    last_bytes: 0,
                    last_tick: Instant::now(),
                    ewma_bps: 0.0,
                    session_seq: inner.session_seq,
                    cancelled: false,
                    completed: false,
                };
                inner.live_downloads.insert(guid.to_string(), dl.clone());
                inner.emit(CaptureEvent::BrowserStreamStarted {
                    guid: dl.guid.clone(),
                    url: dl.url.clone(),
                    filename: dl.filename.clone(),
                    total_bytes: 0,
                    headers: dl.headers.clone(),
                    host_key: dl.host_key.clone(),
                    route_id: dl.route_id.clone(),
                });
                // Apply all buffered progress events strictly in order inside the same lock
                // critical section so no live CDP event can interleave ahead of buffered history.
                let mut outcomes = Vec::new();
                for ev_params in &buffered_progress {
                    let outcome = apply_download_progress_locked(&mut inner, ev_params);
                    if !matches!(outcome, ProgressApplyOutcome::None) {
                        outcomes.push(outcome);
                    }
                }
                Ok((dl, outcomes))
            }
        };
        inflight_guard.disarm();
        let (dl, outcomes) = match dl_or_cancel {
            Ok(pair) => pair,
            Err((cdp_opt, buffered_progress, stage_root, should_close_after_handoff_cancel)) => {
                if let Some(client) = cdp_opt {
                    let _ = client.browser_cancel_download(guid).await;
                }
                let part_path = stage_root.join(sanitize_filename(guid));
                unlink_safe_staging_file(&part_path, &[stage_root.as_path()]);
                for ev_params in buffered_progress {
                    if let Some(fp) = ev_params
                        .get("filePath")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        && let Some(safe_fp) =
                            resolve_safe_staging_path(fp, &[stage_root.as_path()])
                    {
                        unlink_safe_staging_file(&safe_fp, &[stage_root.as_path()]);
                    }
                }
                if should_close_after_handoff_cancel {
                    let mgr = self.clone();
                    tokio::spawn(async move {
                        mgr.close_internal(false, false, Some(snap_seq)).await;
                    });
                }
                return;
            }
        };
        let already_canceled = outcomes
            .iter()
            .any(|o| matches!(o, ProgressApplyOutcome::Canceled { .. }));
        if !already_canceled {
            self.emit_activity(true, "streaming", &dl.url, 0, 0, None);
        }
        for outcome in outcomes {
            self.handle_progress_apply_outcome(outcome);
        }
    }

    fn handle_progress_apply_outcome(&self, outcome: ProgressApplyOutcome) {
        match outcome {
            ProgressApplyOutcome::None => {}
            ProgressApplyOutcome::Completed { dl, stage_root } => {
                let mgr = self.clone();
                tokio::spawn(async move {
                    mgr.finalize_completed_browser_stream(*dl, stage_root).await;
                });
            }
            ProgressApplyOutcome::Canceled {
                guid,
                part_path,
                stage_root,
                session_seq,
            } => {
                unlink_safe_staging_file(&part_path, &[stage_root.as_path()]);
                let should_close = {
                    let mut inner = self.shared.inner.lock();
                    inner.emit(CaptureEvent::BrowserStreamFailed {
                        guid,
                        error: "Browser download cancelled".into(),
                    });
                    let no_streams = !inner.has_active_stream();
                    if no_streams && inner.last_activity.state == "streaming" {
                        let idle = CaptureActivity::default();
                        inner.last_activity = idle.clone();
                        inner.emit(CaptureEvent::Activity(idle));
                    }
                    no_streams && !inner.in_human_gate && !inner.shut_down
                };
                if should_close {
                    let mgr = self.clone();
                    tokio::spawn(async move {
                        mgr.close_internal(false, false, Some(session_seq)).await;
                    });
                }
            }
        }
    }

    pub(super) async fn on_download_progress(&self, params: &Value) {
        let guid = params.get("guid").and_then(|v| v.as_str()).unwrap_or("");
        if guid.is_empty() {
            return;
        }
        let state_str = params.get("state").and_then(|v| v.as_str()).unwrap_or("");

        let outcome = {
            let mut inner = self.shared.inner.lock();
            if !inner.live_downloads.contains_key(guid) {
                if inner.in_flight_download_begins.contains(guid) {
                    let buf = inner
                        .pending_download_progress
                        .entry(guid.to_string())
                        .or_default();
                    // Keep at most the latest inProgress event plus any terminal completed/canceled event.
                    if state_str == "completed" || state_str == "canceled" {
                        if buf.len() >= 8 {
                            buf.drain(..buf.len() - 4);
                        }
                        buf.push(params.clone());
                    } else if let Some(last) = buf.last_mut()
                        && last.get("state").and_then(|v| v.as_str()) == Some("inProgress")
                    {
                        *last = params.clone();
                    } else if buf.len() < 8 {
                        buf.push(params.clone());
                    }
                }
                return;
            }
            apply_download_progress_locked(&mut inner, params)
        };

        self.handle_progress_apply_outcome(outcome);
    }

    pub(super) async fn finalize_completed_browser_stream(
        &self,
        dl: LiveBrowserDownload,
        stage_root: PathBuf,
    ) {
        let raw_s = dl.part_path.to_string_lossy().into_owned();
        let base_part = if let Some(stripped) = raw_s.strip_suffix(".crdownload") {
            PathBuf::from(stripped)
        } else {
            dl.part_path.clone()
        };
        let mut cr_os = base_part.as_os_str().to_os_string();
        cr_os.push(".crdownload");
        let cr_cand = PathBuf::from(cr_os);

        // Wait up to 3s for Windows Defender / Chrome to finalize `.crdownload` -> final file rename
        let mut eff_part = base_part.clone();
        if !eff_part.exists() && cr_cand.exists() {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if eff_part.exists() || !cr_cand.exists() {
                    break;
                }
                {
                    let inner = self.shared.inner.lock();
                    if inner.shut_down || !inner.live_downloads.contains_key(&dl.guid) {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            if !eff_part.exists() && cr_cand.exists() {
                eff_part = cr_cand;
            }
        }

        let Some(safe_path) =
            resolve_safe_staging_path(&eff_part.to_string_lossy(), &[stage_root.as_path()])
                .filter(|p| p.is_file())
        else {
            let should_close = {
                let mut inner = self.shared.inner.lock();
                let removed = inner.live_downloads.remove(&dl.guid);
                if inner.shut_down || removed.is_none() {
                    return;
                }
                inner.emit(CaptureEvent::BrowserStreamFailed {
                    guid: dl.guid.clone(),
                    error: "Completed staging file is missing or failed containment check".into(),
                });
                inner.session_seq == dl.session_seq && !inner.has_active_stream()
            };
            if should_close {
                self.emit_activity(false, "idle", "", 0, 0, Some(false));
                self.close_internal(false, false, Some(dl.session_seq)).await;
            }
            return;
        };

        let cookie_hdr = dl.headers.get("Cookie").cloned().unwrap_or_default();
        let referer = dl
            .headers
            .get("Referer")
            .cloned()
            .unwrap_or_else(|| dl.orig_url.clone());
        let user_agent = dl
            .headers
            .get("User-Agent")
            .cloned()
            .unwrap_or_else(|| DEFAULT_CAPTURE_USER_AGENT.into());

        let should_close = {
            let mut inner = self.shared.inner.lock();
            let removed = inner.live_downloads.remove(&dl.guid);
            if inner.shut_down || removed.is_none() {
                return;
            }
            inner.emit(CaptureEvent::BrowserStreamFinished {
                guid: dl.guid.clone(),
                staging_path: safe_path.clone(),
                filename: dl.filename.clone(),
                total_bytes: dl.total_bytes.max(dl.received_bytes),
            });
            inner.emit(CaptureEvent::Completed(CaptureResult {
                orig_url: dl.orig_url,
                final_url: dl.url,
                filename: dl.filename,
                referer,
                user_agent,
                cookie_header: cookie_hdr,
                headers: dl.headers,
                host_key: dl.host_key,
                route_id: dl.route_id,
                content_length: dl.total_bytes.max(dl.received_bytes),
                supports_range: false,
                downloaded_file: Some(safe_path),
            }));
            inner.session_seq == dl.session_seq && !inner.has_active_stream()
        };
        if should_close {
            self.emit_activity(false, "idle", "", 0, 0, Some(false));
            self.close_internal(false, false, Some(dl.session_seq)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use parking_lot::Mutex;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;
    use tokio_tungstenite::tungstenite::Message;

    #[tokio::test]
    async fn grace_popup_reap_timer_and_html_guard_never_kill_primary_or_allowed_target() {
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
                if method == "Target.closeTarget"
                    && let Some(t) = req["params"]["targetId"].as_str()
                {
                    ct_srv.lock().push(t.to_string());
                }
                let resp = json!({ "id": id, "result": {} });
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/p3-c1-timer-html");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.session_seq = 1;
            inner.headless_mode = true;
            inner.primary_target_id = "TID-PRIMARY".into();
            inner.allowed_page_targets.insert("TID-PRIMARY".into());
            inner.allowed_page_targets.insert("TID-ALLOWED".into());
            inner.context.orig_url = "https://1fichier.com/?abc".into();
            // Simulate stale grace entries (e.g., race before promotion) alongside a true popup
            let exp = Instant::now() + Duration::from_secs(6);
            inner.grace_popup_targets.insert("TID-PRIMARY".into(), exp);
            inner.grace_popup_targets.insert("TID-ALLOWED".into(), exp);
            inner.grace_popup_targets.insert("TID-EVIL".into(), exp);
        }

        // 1. HTML response on primary or allowed tab MUST NEVER close them even if a stale
        //    grace_popup_targets entry existed; HTML on TID-EVIL MUST close TID-EVIL.
        for (req_id, frame_id, url) in [
            ("REQ-P", "TID-PRIMARY", "https://1fichier.com/?abc"),
            ("REQ-A", "TID-ALLOWED", "https://dl.1fichier.com/step2"),
            ("REQ-E", "TID-EVIL", "https://ad-bait.example/landing.zip"),
        ] {
            mgr.on_fetch_request_paused(
                &json!({
                    "requestId": req_id,
                    "frameId": frame_id,
                    "resourceType": "Document",
                    "responseStatusCode": 200,
                    "responseHeaders": [
                        { "name": "Content-Type", "value": "text/html; charset=utf-8" }
                    ],
                    "request": { "url": url, "method": "GET", "headers": {} }
                }),
                None,
            )
            .await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        {
            let closed = closed_targets.lock();
            assert!(
                !closed.contains(&"TID-PRIMARY".to_string()),
                "HTML guard must never close primary target"
            );
            assert!(
                !closed.contains(&"TID-ALLOWED".to_string()),
                "HTML guard must never close allowed target"
            );
            assert!(
                closed.contains(&"TID-EVIL".to_string()),
                "HTML guard must still close third-party grace popup"
            );
        }

        // 2. Grace popup reap timer MUST abort without closing primary/allowed targets and purge
        //    stale grace entries, while still closing an unpromoted third-party popup.
        {
            let mut inner = mgr.shared.inner.lock();
            let exp = Instant::now() + Duration::from_secs(6);
            inner.grace_popup_targets.insert("TID-PRIMARY".into(), exp);
            inner.grace_popup_targets.insert("TID-ALLOWED".into(), exp);
            inner.grace_popup_targets.insert("TID-EVIL-TIMER".into(), exp);
        }
        mgr.spawn_grace_popup_reap_timer_with_delay(
            "TID-PRIMARY".into(),
            1,
            Duration::from_millis(20),
        );
        mgr.spawn_grace_popup_reap_timer_with_delay(
            "TID-ALLOWED".into(),
            1,
            Duration::from_millis(20),
        );
        mgr.spawn_grace_popup_reap_timer_with_delay(
            "TID-EVIL-TIMER".into(),
            1,
            Duration::from_millis(20),
        );
        tokio::time::sleep(Duration::from_millis(90)).await;

        {
            let closed = closed_targets.lock();
            assert!(!closed.contains(&"TID-PRIMARY".to_string()));
            assert!(!closed.contains(&"TID-ALLOWED".to_string()));
            assert!(
                closed.contains(&"TID-EVIL-TIMER".to_string()),
                "unpromoted grace popup must still be reaped on timer expiry"
            );
        }
        {
            let inner = mgr.shared.inner.lock();
            assert!(!inner.grace_popup_targets.contains_key("TID-PRIMARY"));
            assert!(!inner.grace_popup_targets.contains_key("TID-ALLOWED"));
            assert!(!inner.grace_popup_targets.contains_key("TID-EVIL-TIMER"));
        }

        cdp.close().await;
    }

    #[tokio::test]
    async fn unwrap_mode_third_party_shortener_tab_binds_and_configures_when_browser_fetch_enabled()
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(Mutex::new(Vec::<(String, Option<String>, Value)>::new()));
        let rec_srv = recorded.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("").to_string();
                let sid = req
                    .get("sessionId")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                rec_srv.lock().push((method.clone(), sid, params.clone()));
                let resp = match method.as_str() {
                    "Target.attachToTarget" => {
                        let tid = params
                            .get("targetId")
                            .and_then(|v| v.as_str())
                            .unwrap_or("X");
                        json!({ "id": id, "result": { "sessionId": format!("SID-{tid}") } })
                    }
                    "Page.addScriptToEvaluateOnNewDocument" => {
                        json!({ "id": id, "result": { "identifier": "1" } })
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/p3-c2-unwrap-bind");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.session_seq = 1;
            inner.unwrap_mode = true;
            inner.browser_fetch_enabled = true;
            inner.headless_mode = true;
            inner.primary_target_id = "MAIN-1".into();
            inner.context.orig_url = "https://ouo.io/short123".into();
        }

        // 1. Third-party shortener intermediate tab arrives via Target.targetCreated/InfoChanged
        mgr.on_target_changed(&json!({
            "targetInfo": {
                "type": "page",
                "targetId": "TAB-SHORT",
                "url": "https://shrinkme.io/hop2"
            }
        }))
        .await;
        tokio::time::sleep(Duration::from_millis(120)).await;

        {
            let inner = mgr.shared.inner.lock();
            assert!(
                inner.configured_targets.contains("TAB-SHORT"),
                "unwrap_mode intermediate shortener tab must qualify for bind_allowed_target even when browser_fetch_enabled == true"
            );
            assert!(
                !inner.allowed_page_targets.contains("TAB-SHORT"),
                "unwrap_mode intermediate third-party tab must stay out of allowed_page_targets"
            );
            assert!(
                !inner.allowed_target_sessions.contains_key("TAB-SHORT"),
                "unwrap_mode intermediate third-party tab must stay out of allowed_target_sessions"
            );
            assert!(!inner.grace_popup_targets.contains_key("TAB-SHORT"));
        }

        // 2. Blank intermediate tab arriving via Target.attachedToTarget in unwrap_mode also
        //    configures guards/ad-blocking when browser_fetch_enabled == true.
        mgr.on_target_attached(&json!({
            "sessionId": "SID-BLANK-UNWRAP",
            "targetInfo": {
                "type": "page",
                "targetId": "TAB-BLANK-UNWRAP",
                "url": "about:blank"
            }
        }))
        .await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            mgr.shared
                .inner
                .lock()
                .configured_targets
                .contains("TAB-BLANK-UNWRAP"),
            "unwrap_mode blank intermediate tab must configure guards even when browser_fetch_enabled == true"
        );

        {
            let calls = recorded.lock();
            assert!(
                calls.iter().any(|(m, _, p)| {
                    m == "Target.attachToTarget"
                        && p.get("targetId").and_then(|v| v.as_str()) == Some("TAB-SHORT")
                }),
                "expected Target.attachToTarget for TAB-SHORT"
            );
            for expected_sid in ["SID-TAB-SHORT", "SID-BLANK-UNWRAP"] {
                assert!(
                    calls.iter().any(|(m, s, _)| {
                        m == "Network.setBlockedURLs" && s.as_deref() == Some(expected_sid)
                    }),
                    "expected ad-blocking Network.setBlockedURLs on {expected_sid}"
                );
                assert!(
                    calls.iter().any(|(m, s, p)| {
                        m == "Page.addScriptToEvaluateOnNewDocument"
                            && s.as_deref() == Some(expected_sid)
                            && p.get("source")
                                .and_then(|v| v.as_str())
                                .is_some_and(|src| src.contains("__aetherUnwrapMode = true"))
                    }),
                    "expected window.__aetherUnwrapMode = true on {expected_sid}"
                );
                assert!(
                    calls.iter().any(|(m, s, _)| {
                        m == "Emulation.setUserAgentOverride" && s.as_deref() == Some(expected_sid)
                    }),
                    "expected headless UA override on {expected_sid}"
                );
                assert!(
                    !calls
                        .iter()
                        .any(|(m, s, _)| m == "Fetch.enable" && s.as_deref() == Some(expected_sid)),
                    "must NOT send duplicate per-target Fetch.enable on {expected_sid} when browser_fetch_enabled == true"
                );
            }
        }

        cdp.close().await;
    }

    #[tokio::test]
    async fn grace_popup_html_guard_preserves_legitimate_step2_and_oauth_tabs_before_commit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(Mutex::new(Vec::<(String, Option<String>, Value)>::new()));
        let rec_srv = Arc::clone(&recorded);
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("").to_string();
                let sid = req
                    .get("sessionId")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                rec_srv.lock().push((method, sid, params));
                let _ = ws
                    .send(Message::Text(json!({ "id": id, "result": {} }).to_string().into()))
                    .await;
            }
        });
        let cdp = CdpClient::connect(
            &format!("ws://127.0.0.1:{port}"),
            Some(port),
            Duration::from_secs(2),
        )
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.context.orig_url = "https://1fichier.com/?abc123".into();
            inner.primary_target_id = "TID-PRIMARY".into();
            inner.primary_session_id = "SID-PRIMARY".into();
            inner.allowed_page_targets.insert("TID-PRIMARY".into());
            // Newly opened blank tabs awaiting commit in grace_popup_targets:
            inner
                .grace_popup_targets
                .insert("TID-STEP2".into(), Instant::now() + Duration::from_secs(6));
            inner
                .grace_popup_targets
                .insert("TID-OAUTH".into(), Instant::now() + Duration::from_secs(6));
            inner
                .grace_popup_targets
                .insert("TID-AD-POPUP".into(), Instant::now() + Duration::from_secs(6));
        }

        // 1. Same-host Step-2 HTML response before Target.targetInfoChanged MUST NOT be killed
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "req-step2",
                "frameId": "TID-STEP2",
                "resourceType": "Document",
                "responseStatusCode": 200,
                "responseHeaders": [{"name": "Content-Type", "value": "text/html; charset=utf-8"}],
                "request": { "url": "https://dl.1fichier.com/step2", "method": "GET" }
            }),
            None,
        )
        .await;

        // 2. Allowed OAuth / CAPTCHA challenge HTML response before commit MUST NOT be killed
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "req-oauth",
                "frameId": "TID-OAUTH",
                "resourceType": "Document",
                "responseStatusCode": 200,
                "responseHeaders": [{"name": "Content-Type", "value": "text/html"}],
                "request": { "url": "https://challenges.cloudflare.com/turnstile/v0", "method": "GET" }
            }),
            None,
        )
        .await;

        // 3. Third-party ad/bait HTML response in grace_popup_targets MUST still be reaped
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "req-ad",
                "frameId": "TID-AD-POPUP",
                "resourceType": "Document",
                "responseStatusCode": 200,
                "responseHeaders": [{"name": "Content-Type", "value": "text/html"}],
                "request": { "url": "https://ad-bait.example/landing.zip", "method": "GET" }
            }),
            None,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(60)).await;

        {
            let calls = recorded.lock();
            assert!(
                !calls.iter().any(|(m, _, p)| {
                    m == "Target.closeTarget"
                        && matches!(
                            p.get("targetId").and_then(|v| v.as_str()),
                            Some("TID-STEP2" | "TID-OAUTH")
                        )
                }),
                "legitimate Step-2 / CAPTCHA popup tabs must never be killed before commit"
            );
            assert!(
                calls.iter().any(|(m, _, p)| {
                    m == "Target.closeTarget"
                        && p.get("targetId").and_then(|v| v.as_str()) == Some("TID-AD-POPUP")
                }),
                "third-party HTML bait popup must still be closed immediately"
            );
        }

        cdp.close().await;
    }

    #[tokio::test]
    async fn target_changed_blocks_auto_adoption_during_creation_and_rejects_dangerous_urls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(Mutex::new(Vec::<(String, Option<String>, Value)>::new()));
        let rec_srv = Arc::clone(&recorded);
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("").to_string();
                let sid = req
                    .get("sessionId")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                rec_srv.lock().push((method, sid, params));
                let _ = ws
                    .send(Message::Text(json!({ "id": id, "result": {} }).to_string().into()))
                    .await;
            }
        });
        let cdp = CdpClient::connect(
            &format!("ws://127.0.0.1:{port}"),
            Some(port),
            Duration::from_secs(2),
        )
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.context.orig_url = "https://fileq.net/abc".into();
            inner.creating_primary_target = true;
            inner.unwrap_mode = true;
        }

        // While creating_primary_target == true, blank targetCreated must NOT auto-adopt or spawn duplicate bind
        mgr.on_target_changed(&json!({
            "targetInfo": { "type": "page", "targetId": "TID-NEW", "url": "about:blank" }
        }))
        .await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        {
            let inner = mgr.shared.inner.lock();
            assert!(inner.primary_target_id.is_empty());
            assert!(!inner.configured_targets.contains("TID-NEW"));
        }

        // Once creating_primary_target == false, dangerous/SSRF/ad URLs MUST NOT be auto-adopted into primary
        mgr.shared.inner.lock().creating_primary_target = false;
        mgr.shared.inner.lock().unwrap_mode = false;
        for (tid, evil_url) in [
            ("TID-JS", "javascript:alert(1)"),
            ("TID-DATA", "data:text/html,hi"),
            ("TID-SSRF", "http://127.0.0.1:8080/admin"),
        ] {
            mgr.on_target_changed(&json!({
                "targetInfo": { "type": "page", "targetId": tid, "url": evil_url }
            }))
            .await;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            mgr.shared.inner.lock().primary_target_id.is_empty(),
            "dangerous/internal targets must never be adopted as primary_target_id"
        );
        {
            let calls = recorded.lock();
            for tid in ["TID-JS", "TID-DATA", "TID-SSRF"] {
                assert!(
                    calls.iter().any(|(m, _, p)| {
                        m == "Target.closeTarget"
                            && p.get("targetId").and_then(|v| v.as_str()) == Some(tid)
                    }),
                    "untrusted target {tid} must be killed instead of adopted"
                );
            }
        }

        cdp.close().await;
    }
}
