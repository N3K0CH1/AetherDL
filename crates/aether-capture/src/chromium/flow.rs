// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Isolated-world Flow Assistant polling loop, 0-click human-gate detection & toast
//! deduplication across headless→visible promotion, and hidden-first probe helpers.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::Notify;
use url::Url;

use aether_core::quotas::host_key_from_url;
use aether_core::security::normalize_host_dots;

use crate::cdp::DEFAULT_ISOLATED_WORLD_NAME;
use crate::js_assets;
use crate::policy::{
    FlowProbeState, HUMAN_GATE_BANNER_TEXT, SanitizedFlowProbe, is_ad_or_tracker_url,
    is_allowed_capture_navigation, sanitize_flow_probe_result, validate_capture_target_url,
};
use crate::{CaptureError, CaptureEvent};

use super::{
    CaptureSessionManager, MAX_FLOW_CLICK_STEPS, MAX_POPUP_RETRY_CLICKS,
    STALL_IDENTICAL_COUNTDOWN_TICKS, STUCK_REVEAL_TICKS,
};

pub(super) const MAX_SUB_TARGET_EVAL_FAILURES: u32 = 3;

/// Return `true` only for terminal CDP target/session closure errors; transient errors
/// (`CdpTimeout`, mid-navigation `IsolatedWorldUnavailable`, etc.) return `false` so
/// Step-2 allowed tabs are not permanently dropped on a single transient blip.
pub(super) fn is_terminal_sub_target_eval_error(err: &CaptureError) -> bool {
    match err {
        CaptureError::CdpTimeout(_) => false,
        CaptureError::CdpProtocol(msg) | CaptureError::IsolatedWorldUnavailable(msg) => {
            let low = msg.to_ascii_lowercase();
            low.contains("session with given id not found")
                || low.contains("session not found")
                || low.contains("no target with given id")
                || low.contains("target closed")
                || low.contains("socket closed")
                || low.contains("disconnected")
                || low.contains("-32001")
        }
        _ => false,
    }
}

/// Extract a string result from CDP `Runtime.evaluate`, returning `None` if an uncaught JS
/// exception (`exceptionDetails`) occurred or `/result/value` is not a string.
pub(super) fn extract_eval_string_result(res: &Value) -> Option<&str> {
    if res.get("exceptionDetails").is_some() {
        return None;
    }
    res.pointer("/result/value").and_then(|v| v.as_str())
}

fn canonicalize_toast_url(raw: &str) -> String {
    let trimmed = raw.trim();
    Url::parse(trimmed)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| trimmed.to_string())
}

pub(super) fn status_host_from_url(url: &str) -> String {
    let Ok(parsed) = Url::parse(url.trim()) else {
        return String::new();
    };
    let h = parsed
        .host_str()
        .map(normalize_host_dots)
        .unwrap_or_default();
    if let Some(stripped) = h.strip_prefix("www.")
        && !stripped.is_empty()
    {
        return stripped.to_string();
    }
    h
}

impl CaptureSessionManager {
    /// Clear consecutive `eval_isolated` failure counter for a Step-2 allowed tab if `sub_sid`
    /// still matches the active session mapping.
    pub(super) fn clear_sub_target_eval_failures(&self, sub_tid: &str, sub_sid: &str) {
        self.shared
            .inner
            .lock()
            .targets
            .clear_sub_target_eval_failures(sub_tid, sub_sid);
    }

    /// Record an `eval_isolated` error on a Step-2 allowed tab and evict it from session/config
    /// state only on a terminal target-closed / session-not-found error or after
    /// `MAX_SUB_TARGET_EVAL_FAILURES` consecutive failures.
    /// Returns `true` if `sub_tid` was evicted; ignores stale `sub_sid` races immediately.
    pub(super) fn record_sub_target_eval_error(
        &self,
        sub_tid: &str,
        sub_sid: &str,
        err: &CaptureError,
    ) -> bool {
        let terminal = is_terminal_sub_target_eval_error(err);
        let (evicted, cdp) = {
            let mut inner = self.shared.inner.lock();
            let ev = inner.targets.record_sub_target_eval_error(
                sub_tid,
                sub_sid,
                terminal,
                MAX_SUB_TARGET_EVAL_FAILURES,
            );
            if ev {
                inner.evict_session_id(sub_sid);
            }
            (ev, if ev { inner.cdp.clone() } else { None })
        };
        if let Some(client) = cdp {
            client.clear_isolated_world_cache(Some(sub_sid));
        }
        evicted
    }

    /// Re-verify under the mutex that `(sub_tid, sub_sid)` is still an active allowed target for
    /// `expected_seq` and that `sub_url` is a valid, allowed, non-ad navigation before promoting
    /// `sub_tid` to primary. Prevents TOCTOU hijack by evicted or third-party tabs.
    pub(super) fn try_promote_sub_target_probe(
        &self,
        expected_seq: u64,
        sub_tid: &str,
        sub_sid: &str,
        sub_url: &str,
    ) -> bool {
        let trimmed_url = sub_url.trim();
        if trimmed_url.is_empty() {
            return false;
        }
        let mut inner = self.shared.inner.lock();
        if inner.session_seq != expected_seq
            || inner.targets.allowed_step_session(sub_tid) != Some(sub_sid)
        {
            return false;
        }
        let orig_url = inner.context.orig_url.clone();
        if validate_capture_target_url(&orig_url, trimmed_url).is_err()
            || !is_allowed_capture_navigation(trimmed_url, &orig_url)
            || is_ad_or_tracker_url(trimmed_url)
        {
            return false;
        }
        if !inner.targets.promote_step_to_primary(sub_tid, sub_sid) {
            return false;
        }
        inner.current_url = trimmed_url.to_string();
        true
    }

    /// Run `hidden_probe.js` inside the isolated world of the active primary session (0-click gate check).
    pub async fn run_hidden_probe(&self) -> Result<Option<SanitizedFlowProbe>, CaptureError> {
        let (cdp, sid, cur_url, orig_url) = {
            let inner = self.shared.inner.lock();
            (
                inner.cdp.clone(),
                inner.targets.primary_session().to_string(),
                inner.current_url.clone(),
                inner.context.orig_url.clone(),
            )
        };
        let Some(client) = cdp else {
            return Ok(None);
        };
        if sid.is_empty() {
            return Ok(None);
        }
        let val = client
            .eval_isolated(
                &sid,
                js_assets::hidden_probe_js(),
                DEFAULT_ISOLATED_WORLD_NAME,
                true,
                Duration::from_secs(2),
            )
            .await?;
        let raw_str = extract_eval_string_result(&val).unwrap_or("");
        if raw_str.is_empty() {
            return Ok(None);
        }
        let Ok(parsed) = serde_json::from_str::<Value>(raw_str) else {
            return Ok(None);
        };
        let trusted_url = if cur_url.is_empty() {
            &orig_url
        } else {
            &cur_url
        };
        let hk = host_key_from_url(&orig_url);
        Ok(sanitize_flow_probe_result(&parsed, trusted_url, &hk))
    }

    pub(super) fn spawn_flow_assistant(&self, expected_seq: u64, stop: Arc<Notify>) {
        {
            let inner = self.shared.inner.lock();
            if inner.unwrap_mode || !inner.context.auto_advance {
                return;
            }
        }
        let mgr = self.clone();
        tokio::spawn(async move {
            mgr.flow_assistant_loop(expected_seq, stop).await;
        });
    }

    async fn flow_assistant_loop(&self, expected_seq: u64, stop: Arc<Notify>) {
        loop {
            let wait_dur = {
                let mut inner = self.shared.inner.lock();
                if inner.shut_down
                    || inner.session_seq != expected_seq
                    || inner.flow_stopped_seq == expected_seq
                    || inner.unwrap_mode
                    || inner.preintercept_claimed
                    || inner
                        .live_downloads
                        .values()
                        .any(|d| d.session_seq == expected_seq)
                {
                    return;
                }
                let d = inner
                    .next_poll_interval
                    .clamp(Duration::from_millis(450), Duration::from_millis(2500));
                inner.next_poll_interval = Duration::from_millis(1150);
                d
            };
            tokio::select! {
                _ = stop.notified() => return,
                _ = tokio::time::sleep(wait_dur) => {}
            }

            let (cdp, tid, mut sid, extra_sessions, popup_since_click, popup_ts_snap) = {
                let inner = self.shared.inner.lock();
                if inner.shut_down
                    || inner.session_seq != expected_seq
                    || inner.flow_stopped_seq == expected_seq
                    || inner.unwrap_mode
                    || inner.preintercept_claimed
                    || inner
                        .live_downloads
                        .values()
                        .any(|d| d.session_seq == expected_seq)
                {
                    return;
                }
                let now = Instant::now();
                let popup_snap = inner.last_popup_blocked_at;
                let since_click = popup_snap
                    .map(|pt| {
                        let after_click = inner
                            .last_click_at
                            .map(|ct| pt + Duration::from_millis(200) >= ct)
                            .unwrap_or(true);
                        after_click && now.saturating_duration_since(pt) <= Duration::from_secs(8)
                    })
                    .unwrap_or(false);
                (
                    inner.cdp.clone(),
                    inner.targets.primary_id().to_string(),
                    inner.targets.primary_session().to_string(),
                    inner.targets.allowed_step_sessions(),
                    since_click,
                    popup_snap,
                )
            };

            let Some(client) = cdp else { return };
            if client.is_closed() {
                return;
            }
            if sid.is_empty() && !tid.is_empty() {
                self.bind_primary_target(&tid).await;
                sid = self
                    .shared
                    .inner
                    .lock()
                    .targets
                    .primary_session()
                    .to_string();
            }
            if sid.is_empty() && extra_sessions.is_empty() {
                continue;
            }

            let mut probe_expr = String::from("window.__aetherCdpTrustedClick = true;\n");
            if popup_since_click {
                probe_expr.push_str(
                    "try { window.__aetherPopupBlockedAt = Math.max(Number(window.__aetherPopupBlockedAt || 0), Date.now()); } catch (_) {}\n",
                );
            }
            probe_expr.push_str(js_assets::flow_assistant_probe_js());

            let mut raw_val: Option<String> = None;
            let mut eval_sid = sid.clone();
            let mut eval_ok = false;

            if !sid.is_empty() {
                match client
                    .eval_isolated(
                        &sid,
                        &probe_expr,
                        DEFAULT_ISOLATED_WORLD_NAME,
                        true,
                        Duration::from_secs(2),
                    )
                    .await
                {
                    Ok(res) => {
                        if let Some(s) = extract_eval_string_result(&res) {
                            eval_ok = true;
                            if !s.is_empty() {
                                raw_val = Some(s.to_string());
                            }
                        }
                    }
                    Err(err) => {
                        if is_terminal_sub_target_eval_error(&err) && !tid.is_empty() {
                            let should_rebind = {
                                let mut inner = self.shared.inner.lock();
                                if !inner.shut_down
                                    && inner.session_seq == expected_seq
                                    && inner.targets.clear_primary_session_if_matches(&tid, &sid)
                                {
                                    inner.evict_session_id(&sid);
                                    true
                                } else {
                                    false
                                }
                            };
                            if should_rebind {
                                client.clear_isolated_world_cache(Some(&sid));
                                self.bind_primary_target(&tid).await;
                            }
                        }
                    }
                }
            }

            // Evaluate Step-2 allowed tabs if primary tab is idle/already_clicked
            let primary_state = raw_val
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|v| v.get("state").and_then(|s| s.as_str()).map(str::to_string))
                .unwrap_or_default();

            if !extra_sessions.is_empty()
                && (raw_val.is_none()
                    || matches!(primary_state.as_str(), "idle" | "already_clicked"))
            {
                let visited = self.shared.inner.lock().targets.visited_primaries().clone();
                for (sub_tid, sub_sid) in extra_sessions.into_iter().rev() {
                    if sub_sid.is_empty() || sub_sid == sid {
                        continue;
                    }
                    match client
                        .eval_isolated(
                            &sub_sid,
                            &probe_expr,
                            DEFAULT_ISOLATED_WORLD_NAME,
                            true,
                            Duration::from_secs(2),
                        )
                        .await
                    {
                        Ok(sub_res) => {
                            self.clear_sub_target_eval_failures(&sub_tid, &sub_sid);
                            let Some(sv) = extract_eval_string_result(&sub_res) else {
                                continue;
                            };
                            let Ok(sub_obj) = serde_json::from_str::<Value>(sv) else {
                                continue;
                            };
                            let sub_state =
                                sub_obj.get("state").and_then(|v| v.as_str()).unwrap_or("");
                            let sub_reason =
                                sub_obj.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                            if sub_reason == "blank_page" {
                                continue;
                            }
                            if matches!(sub_state, "idle" | "already_clicked")
                                && visited.contains(&sub_tid)
                            {
                                continue;
                            }
                            let sub_url = sub_obj.get("url").and_then(|v| v.as_str()).unwrap_or("");
                            if !self.try_promote_sub_target_probe(
                                expected_seq,
                                &sub_tid,
                                &sub_sid,
                                sub_url,
                            ) {
                                continue;
                            }
                            eval_ok = true;
                            raw_val = Some(sv.to_string());
                            eval_sid = sub_sid;
                            let can_activate = {
                                let inner = self.shared.inner.lock();
                                !inner.window_hidden
                                    && !inner.window_minimized
                                    && !inner.headless_mode
                            };
                            if can_activate {
                                let _ = client.target_activate_target(&sub_tid);
                            }
                            break;
                        }
                        Err(err) => {
                            let _ = self.record_sub_target_eval_error(&sub_tid, &sub_sid, &err);
                        }
                    }
                }
            }

            if popup_since_click && eval_ok {
                let mut inner = self.shared.inner.lock();
                if inner.last_popup_blocked_at == popup_ts_snap {
                    inner.last_popup_blocked_at = None;
                }
            }

            if let Some(raw_json) = raw_val {
                self.handle_flow_probe_result(
                    &raw_json,
                    expected_seq,
                    &eval_sid,
                    popup_since_click,
                )
                .await;
            }
        }
    }

    pub(super) async fn handle_flow_probe_result(
        &self,
        raw_json: &str,
        expected_seq: u64,
        session_id: &str,
        popup_since_click: bool,
    ) {
        let Ok(parsed_val) = serde_json::from_str::<Value>(raw_json) else {
            return;
        };
        let (cdp, tid, sid, trusted_url, orig_url) = {
            let inner = self.shared.inner.lock();
            if inner.session_seq != expected_seq
                || inner.preintercept_claimed
                || inner
                    .live_downloads
                    .values()
                    .any(|d| d.session_seq == expected_seq)
            {
                return;
            }
            (
                inner.cdp.clone(),
                inner.targets.primary_id().to_string(),
                if session_id.is_empty() {
                    inner.targets.primary_session().to_string()
                } else {
                    session_id.to_string()
                },
                if inner.current_url.is_empty() {
                    inner.context.orig_url.clone()
                } else {
                    inner.current_url.clone()
                },
                inner.context.orig_url.clone(),
            )
        };

        let trusted_hk = host_key_from_url(&orig_url);
        let Some(probe) = sanitize_flow_probe_result(&parsed_val, &trusted_url, &trusted_hk) else {
            return;
        };

        let was_in_gate = {
            let mut inner = self.shared.inner.lock();
            if inner.session_seq != expected_seq || inner.preintercept_claimed {
                return;
            }
            let url_changed = !probe.url.is_empty()
                && !inner.last_observed_url.is_empty()
                && probe.url != inner.last_observed_url;
            if !probe.url.is_empty() && probe.url != inner.last_observed_url {
                inner.last_observed_url = probe.url.clone();
                inner.stuck_ticks = 0;
                inner.blank_ticks = 0;
                inner.in_progress_ticks = 0;
            }
            let was = inner.in_human_gate;
            if probe.state == FlowProbeState::HumanGate {
                inner.in_human_gate = true;
                inner.non_human_gate_ticks = 0;
                if url_changed && inner.human_gate_notified_seq == expected_seq {
                    inner.human_gate_notified_seq = 0;
                }
            } else {
                inner.in_human_gate = false;
                if inner.human_gate_notified_seq == expected_seq {
                    inner.non_human_gate_ticks = inner.non_human_gate_ticks.saturating_add(1);
                    if url_changed || inner.non_human_gate_ticks >= 2 {
                        inner.human_gate_notified_seq = 0;
                        inner.non_human_gate_ticks = 0;
                    }
                } else {
                    inner.non_human_gate_ticks = 0;
                }
            }
            was
        };

        match probe.state {
            FlowProbeState::CdpClick | FlowProbeState::Clicked => {
                if probe.state == FlowProbeState::CdpClick && !probe.coords_valid {
                    let reveal_stuck = {
                        let mut inner = self.shared.inner.lock();
                        inner.stuck_ticks += 1;
                        inner.stuck_ticks >= STUCK_REVEAL_TICKS
                    };
                    if reveal_stuck
                        && let Some(ref client) = cdp
                        && self.is_window_hidden_or_minimized(client, &tid).await
                    {
                        self.emit_activity(true, "human_gate", &probe.url, 0, 0, Some(true));
                        self.restore_and_focus_window(client, &tid, &sid, "human_gate")
                            .await;
                    }
                    return;
                }
                let (allow_click, hit_cap) = {
                    let mut inner = self.shared.inner.lock();
                    if popup_since_click {
                        inner.popup_retry_count += 1;
                    }
                    let popup_cap_hit = inner.popup_retry_count > MAX_POPUP_RETRY_CLICKS;
                    if popup_cap_hit || inner.flow_step_count >= MAX_FLOW_CLICK_STEPS {
                        inner.flow_stopped_seq = expected_seq;
                        inner.flow_stop.notify_waiters();
                        (false, true)
                    } else {
                        inner.countdown_last_val = None;
                        inner.countdown_initial_secs = 0;
                        inner.countdown_same_ticks = 0;
                        inner.in_progress_ticks = 0;
                        inner.stuck_ticks = 0;
                        inner.flow_step_count += 1;
                        inner.last_click_at = Some(Instant::now());
                        let capped_now = inner.flow_step_count >= MAX_FLOW_CLICK_STEPS;
                        // Give the final (12th) click a brief settle window so it can trigger a
                        // download/navigation instead of immediately killing headless Chromium.
                        inner.next_poll_interval = if capped_now {
                            Duration::from_millis(2200)
                        } else {
                            Duration::from_millis(650)
                        };
                        (true, capped_now)
                    }
                };
                if allow_click {
                    if probe.state == FlowProbeState::CdpClick
                        && let Some(ref client) = cdp
                        && !sid.is_empty()
                    {
                        let can_activate = {
                            let inner = self.shared.inner.lock();
                            !inner.window_hidden && !inner.window_minimized && !inner.headless_mode
                        };
                        if !tid.is_empty() && can_activate {
                            let _ = client.target_activate_target(&tid);
                        }
                        client.dispatch_trusted_click(probe.x, probe.y, &sid).await;
                    }
                    let _ = hit_cap;
                    self.emit_activity(true, "advancing", &probe.url, 0, 0, None);
                    return;
                }
                // Click/retry cap hit: reveal browser so user can complete remaining step manually
                self.emit_activity(true, "human_gate", &probe.url, 0, 0, Some(true));
                if let Some(ref client) = cdp
                    && self.is_window_hidden_or_minimized(client, &tid).await
                {
                    self.restore_and_focus_window(client, &tid, &sid, "human_gate")
                        .await;
                }
            }

            FlowProbeState::HumanGate => {
                // Strict 0-click human-gate policy: reveal/promote browser immediately; NEVER click!
                let (need_notify, need_restore) = {
                    let mut inner = self.shared.inner.lock();
                    inner.countdown_last_val = None;
                    inner.countdown_initial_secs = 0;
                    inner.countdown_same_ticks = 0;
                    inner.in_progress_ticks = 0;
                    inner.stuck_ticks = 0;
                    let suppressed = inner.suppress_human_gate_toast_url.take().is_some_and(|u| {
                        canonicalize_toast_url(&u) == canonicalize_toast_url(&probe.url)
                    });
                    let notify = if suppressed {
                        inner.human_gate_notified_seq = expected_seq;
                        false
                    } else if inner.human_gate_notified_seq != expected_seq {
                        inner.human_gate_notified_seq = expected_seq;
                        true
                    } else {
                        false
                    };
                    let restore = notify
                        || inner.window_hidden
                        || inner.window_minimized
                        || inner.headless_mode;
                    (notify, restore)
                };
                self.emit_activity(
                    true,
                    "human_gate",
                    &probe.url,
                    probe.seconds,
                    probe.seconds,
                    Some(true),
                );
                let mut restored_ok = true;
                if need_restore && let Some(ref client) = cdp {
                    restored_ok = self
                        .restore_and_focus_window(client, &tid, &sid, "human_gate")
                        .await;
                }
                if need_notify && restored_ok {
                    let host = status_host_from_url(&probe.url);
                    self.shared
                        .inner
                        .lock()
                        .emit(CaptureEvent::CaptchaRequired {
                            url: probe.url.clone(),
                            host,
                            message: HUMAN_GATE_BANNER_TEXT.into(),
                        });
                }
            }

            FlowProbeState::Countdown => {
                let (init_secs, should_reveal_stall) = {
                    let mut inner = self.shared.inner.lock();
                    inner.stuck_ticks = 0;
                    inner.in_progress_ticks = 0;
                    if inner.countdown_initial_secs == 0
                        || probe.seconds > inner.countdown_initial_secs
                    {
                        inner.countdown_initial_secs = probe.seconds;
                    }
                    if inner.countdown_last_val == Some(probe.seconds) {
                        inner.countdown_same_ticks += 1;
                    } else {
                        inner.countdown_last_val = Some(probe.seconds);
                        inner.countdown_same_ticks = 1;
                    }
                    inner.next_poll_interval =
                        if probe.seconds <= 1 && inner.countdown_same_ticks == 1 {
                            Duration::from_millis(650)
                        } else {
                            Duration::from_millis(1050)
                        };
                    // Minute-only countdowns (e.g. "Please wait 2 minutes" -> 120s) stay unchanged
                    // for up to 60s before decrementing; don't kill headless Chromium after 3s!
                    let stall_limit = if probe.seconds >= 60 && probe.seconds.is_multiple_of(60) {
                        65
                    } else {
                        STALL_IDENTICAL_COUNTDOWN_TICKS
                    };
                    let stall = inner.countdown_same_ticks >= stall_limit
                        && inner.countdown_stall_revealed_seq != expected_seq;
                    (inner.countdown_initial_secs, stall)
                };
                self.emit_activity(
                    true,
                    "countdown",
                    &probe.url,
                    probe.seconds,
                    init_secs,
                    None,
                );
                if should_reveal_stall
                    && let Some(ref client) = cdp
                    && self.is_window_hidden_or_minimized(client, &tid).await
                {
                    self.shared.inner.lock().countdown_stall_revealed_seq = expected_seq;
                    self.emit_activity(
                        true,
                        "countdown",
                        &probe.url,
                        probe.seconds,
                        init_secs,
                        Some(true),
                    );
                    self.restore_and_focus_window(client, &tid, &sid, "countdown")
                        .await;
                }
            }

            FlowProbeState::InProgress => {
                let should_reveal = {
                    let mut inner = self.shared.inner.lock();
                    inner.countdown_last_val = None;
                    inner.countdown_initial_secs = 0;
                    inner.countdown_same_ticks = 0;
                    inner.in_progress_ticks += 1;
                    if inner.in_progress_ticks > 10 {
                        inner.stuck_ticks += 1;
                    } else {
                        inner.stuck_ticks = 0;
                    }
                    inner.stuck_ticks >= STUCK_REVEAL_TICKS
                        && inner.stuck_revealed_seq != expected_seq
                };
                self.emit_activity(true, "probing", &probe.url, 0, 0, None);
                if should_reveal
                    && let Some(ref client) = cdp
                    && self.is_window_hidden_or_minimized(client, &tid).await
                {
                    self.shared.inner.lock().stuck_revealed_seq = expected_seq;
                    self.emit_activity(true, "probing", &probe.url, 0, 0, Some(true));
                    self.restore_and_focus_window(client, &tid, &sid, "probing")
                        .await;
                }
            }

            FlowProbeState::Cooldown => {
                let fire = {
                    let mut inner = self.shared.inner.lock();
                    inner.countdown_last_val = None;
                    inner.countdown_initial_secs = 0;
                    inner.countdown_same_ticks = 0;
                    inner.in_progress_ticks = 0;
                    inner.stuck_ticks = 0;
                    if inner.cooldown_notified_seq != expected_seq {
                        inner.cooldown_notified_seq = expected_seq;
                        inner.flow_stopped_seq = expected_seq;
                        inner.flow_stop.notify_waiters();
                        true
                    } else {
                        false
                    }
                };
                if fire {
                    let msg = if probe.message.is_empty() {
                        "Host free download cooldown active".into()
                    } else {
                        probe.message
                    };
                    self.shared
                        .inner
                        .lock()
                        .emit(CaptureEvent::CooldownDetected {
                            orig_url,
                            current_url: probe.url,
                            host_key: probe.host_key,
                            wait_seconds: probe.wait_seconds,
                            message: msg,
                        });
                }
            }

            FlowProbeState::Idle | FlowProbeState::AlreadyClicked => {
                let (had_transient, should_reveal, cap_reached) = {
                    let mut inner = self.shared.inner.lock();
                    if inner.flow_step_count >= MAX_FLOW_CLICK_STEPS {
                        inner.flow_stopped_seq = expected_seq;
                        inner.flow_stop.notify_waiters();
                        (false, false, true)
                    } else {
                        let transient = inner.countdown_last_val.is_some()
                            || inner.countdown_initial_secs > 0
                            || inner.in_progress_ticks > 0
                            || was_in_gate;
                        inner.countdown_last_val = None;
                        inner.countdown_initial_secs = 0;
                        inner.countdown_same_ticks = 0;
                        inner.in_progress_ticks = 0;
                        if probe.reason == "blank_page" {
                            inner.blank_ticks += 1;
                            if inner.blank_ticks > 4 {
                                inner.stuck_ticks += 1;
                            }
                        } else {
                            inner.stuck_ticks += 1;
                        }
                        let rev = inner.stuck_ticks >= STUCK_REVEAL_TICKS
                            && inner.stuck_revealed_seq != expected_seq;
                        (transient, rev, false)
                    }
                };
                if cap_reached {
                    // Final click settled without starting a download: reveal browser so user can finish.
                    self.emit_activity(true, "human_gate", &probe.url, 0, 0, Some(true));
                    if let Some(ref client) = cdp
                        && self.is_window_hidden_or_minimized(client, &tid).await
                    {
                        self.restore_and_focus_window(client, &tid, &sid, "human_gate")
                            .await;
                    }
                } else if should_reveal {
                    if let Some(ref client) = cdp
                        && self.is_window_hidden_or_minimized(client, &tid).await
                    {
                        self.shared.inner.lock().stuck_revealed_seq = expected_seq;
                        self.emit_activity(true, "probing", &probe.url, 0, 0, Some(true));
                        self.restore_and_focus_window(client, &tid, &sid, "probing")
                            .await;
                    }
                } else if had_transient {
                    self.emit_activity(true, "probing", &probe.url, 0, 0, None);
                }
            }
        }
    }
}
