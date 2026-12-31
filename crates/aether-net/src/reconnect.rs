// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Safe-gated external IP rotation / reconnect coordinator with serialized locking,
//! 60s minimum interval, wait-for-active vs pause-resumables gating, direct IP probing
//! (rejecting non-IP HTML and never running under `always_proxy`), shell execution with
//! 60s timeout & process-tree cancellation, 6x1s IP change polling, and direct IP-scoped
//! cooldown clearing on verified rotation.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aether_core::models::AppSettings;
use aether_core::platform::{
    ChildProcessTreeGuard, configure_async_background_command, spawn_async_command_retry_busy,
};
use aether_core::quotas::QuotaTracker;
use aether_core::security::redact_proxy_secrets;
use futures::StreamExt;
use http::Method;
use parking_lot::Mutex as SyncMutex;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::client::{
    HttpClientConfig, clear_chrome_tls_hosts, clear_dns_cache, clear_http_client_pool,
    get_or_build_http_client, send_with_redirects,
};
use crate::{CancelToken, RECONNECT_MIN_INTERVAL_SECONDS};

const DEFAULT_IP_PROBES: &[&str] = &[
    "https://api.ipify.org?format=json",
    "https://icanhazip.com",
    "https://ifconfig.me/ip",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconnectResult {
    pub ok: bool,
    pub old_ip: String,
    pub new_ip: String,
    pub message: String,
}

pub type ListActiveTransfersFn =
    Arc<dyn Fn(&str, &HashSet<String>) -> (Vec<String>, Vec<String>) + Send + Sync>;
pub type TransferActionFn = Arc<dyn Fn(&str) + Send + Sync>;
pub type TransferRunningFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;
pub type ResumeTransfersFn = Arc<dyn Fn(&[String]) + Send + Sync>;
pub type AlwaysProxyCheckFn = Arc<dyn Fn() -> bool + Send + Sync>;

/// Callbacks allowing `ReconnectCoordinator` to inspect and gate active transfers
/// without tight coupling to `DownloadManager`.
#[derive(Clone)]
pub struct ReconnectHooks {
    /// Given `(trigger_download_id, waiter_ids)`, return `(non_resumable_ids, resumable_ids)`.
    pub list_active_transfers: ListActiveTransfersFn,
    /// Pause a resumable transfer temporarily before executing the reconnect command.
    pub pause_transfer: TransferActionFn,
    /// Return true if `download_id` still has a live worker task unwinding.
    pub is_transfer_running: TransferRunningFn,
    /// Re-queue temporarily paused transfers once reconnect completes.
    pub resume_transfers: ResumeTransfersFn,
    /// Optional live check returning `true` if the user enabled `always_proxy` mode mid-wait.
    pub is_always_proxy: Option<AlwaysProxyCheckFn>,
}

impl Default for ReconnectHooks {
    fn default() -> Self {
        Self {
            list_active_transfers: Arc::new(|_, _| (Vec::new(), Vec::new())),
            pause_transfer: Arc::new(|_| {}),
            is_transfer_running: Arc::new(|_| false),
            resume_transfers: Arc::new(|_| {}),
            is_always_proxy: None,
        }
    }
}

struct ReconnectState {
    last_auto_mono: Option<Instant>,
    waiters: HashSet<String>,
    last_ok: Option<ReconnectResult>,
    poll_attempts: usize,
    poll_interval: Duration,
    cmd_timeout: Duration,
}

const RECONNECT_PIPE_CAP_BYTES: usize = 64 * 1024;
const MAX_IP_PROBE_BODY_BYTES: usize = 4 * 1024;

struct WaiterGuard<'a> {
    state: &'a SyncMutex<ReconnectState>,
    id: Option<String>,
}

impl<'a> WaiterGuard<'a> {
    fn new(state: &'a SyncMutex<ReconnectState>, trigger_download_id: &str) -> Self {
        let id = if trigger_download_id.is_empty() {
            None
        } else {
            let s = trigger_download_id.to_string();
            state.lock().waiters.insert(s.clone());
            Some(s)
        };
        Self { state, id }
    }

    fn disarm(&mut self) {
        if let Some(id) = self.id.take() {
            self.state.lock().waiters.remove(&id);
        }
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.disarm();
    }
}

struct PendingReconnectGuard<'a> {
    pending: &'a AtomicBool,
    hooks: &'a ReconnectHooks,
    shutdown_token: &'a CancelToken,
    temporarily_paused: Vec<String>,
    active_child_guard: Option<ChildProcessTreeGuard>,
}

impl<'a> PendingReconnectGuard<'a> {
    fn new(
        pending: &'a AtomicBool,
        hooks: &'a ReconnectHooks,
        shutdown_token: &'a CancelToken,
    ) -> Self {
        pending.store(true, Ordering::Release);
        Self {
            pending,
            hooks,
            shutdown_token,
            temporarily_paused: Vec::new(),
            active_child_guard: None,
        }
    }
}

impl Drop for PendingReconnectGuard<'_> {
    fn drop(&mut self) {
        self.active_child_guard = None;
        self.pending.store(false, Ordering::Release);
        if !self.temporarily_paused.is_empty() && !self.shutdown_token.load(Ordering::Relaxed) {
            (self.hooks.resume_transfers)(&self.temporarily_paused);
        }
    }
}

struct AbortTaskGuard<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortTaskGuard<T> {
    fn new(handle: Option<tokio::task::JoinHandle<T>>) -> Self {
        Self(handle)
    }

    fn as_mut_handle(&mut self) -> Option<&mut tokio::task::JoinHandle<T>> {
        self.0.as_mut()
    }

    fn take(&mut self) -> Option<tokio::task::JoinHandle<T>> {
        self.0.take()
    }

    fn abort(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

impl<T> Drop for AbortTaskGuard<T> {
    fn drop(&mut self) {
        self.abort();
    }
}

fn drain_async_pipe_bounded<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    mut pipe: R,
    max_bytes: usize,
) -> tokio::task::JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match pipe.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < max_bytes {
                        let take = n.min(max_bytes - out.len());
                        out.extend_from_slice(&buf[..take]);
                    }
                }
                Err(_) => break,
            }
        }
        out
    })
}

/// Serialized coordinator for external router/VPN IP rotation scripts.
pub struct ReconnectCoordinator {
    exec_lock: AsyncMutex<()>,
    state: SyncMutex<ReconnectState>,
    success_gen: AtomicU64,
    pending: AtomicBool,
}

impl Default for ReconnectCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl ReconnectCoordinator {
    pub fn new() -> Self {
        Self {
            exec_lock: AsyncMutex::new(()),
            state: SyncMutex::new(ReconnectState {
                last_auto_mono: None,
                waiters: HashSet::new(),
                last_ok: None,
                poll_attempts: 6,
                poll_interval: Duration::from_secs(1),
                cmd_timeout: Duration::from_secs(60),
            }),
            success_gen: AtomicU64::new(0),
            pending: AtomicBool::new(false),
        }
    }

    /// Tune polling attempts/interval/timeout (useful for unit tests).
    pub fn configure_timings(
        &self,
        poll_attempts: usize,
        poll_interval: Duration,
        cmd_timeout: Duration,
    ) {
        let mut st = self.state.lock();
        st.poll_attempts = poll_attempts.max(1);
        st.poll_interval = poll_interval;
        st.cmd_timeout = cmd_timeout;
    }

    pub fn is_pending(&self) -> bool {
        self.pending.load(Ordering::Relaxed)
    }

    /// Probe the current direct public IP (never using any proxy and strictly rejecting
    /// HTML / non-IP responses). Returns empty string if unreachable or under `always_proxy`.
    pub async fn probe_direct_ip(
        settings: &AppSettings,
        probe_url_override: Option<&str>,
    ) -> String {
        Self::probe_direct_ip_guarded(settings, probe_url_override, None, None, None).await
    }

    async fn probe_direct_ip_guarded(
        settings: &AppSettings,
        probe_url_override: Option<&str>,
        hooks: Option<&ReconnectHooks>,
        cancel_token: Option<&CancelToken>,
        shutdown_token: Option<&CancelToken>,
    ) -> String {
        let is_always_proxy_fn = hooks.and_then(|h| h.is_always_proxy.as_ref());
        let aborted_now = || {
            settings.proxy_mode.eq_ignore_ascii_case("always_proxy")
                || is_always_proxy_fn.is_some_and(|f| f())
                || cancel_token.is_some_and(|c| c.load(Ordering::Relaxed))
                || shutdown_token.is_some_and(|s| s.load(Ordering::Relaxed))
        };
        if aborted_now() {
            return String::new();
        }
        let candidates: Vec<&str> =
            match probe_url_override.map(str::trim).filter(|s| !s.is_empty()) {
                Some(u) => vec![u],
                None => DEFAULT_IP_PROBES.to_vec(),
            };

        for target in candidates {
            if aborted_now() {
                return String::new();
            }
            let mut cfg = HttpClientConfig::for_target(target, None, None);
            cfg.connect_timeout = Duration::from_secs(4);
            cfg.read_timeout = Some(Duration::from_secs(6));
            cfg.timeout = Some(Duration::from_secs(6));
            cfg.identity_encoding = false;
            cfg.trust_env_proxy = false;
            let Ok(client) = get_or_build_http_client(&cfg) else {
                continue;
            };
            let mut hdrs = HashMap::new();
            hdrs.insert("Accept".into(), "application/json, text/plain;q=0.9".into());
            let Some(send_res) = race_with_stop_or_always_proxy(
                send_with_redirects(&client, Method::GET, target, &hdrs, false, None, None),
                cancel_token,
                shutdown_token,
                is_always_proxy_fn,
            )
            .await
            else {
                return String::new();
            };
            let Ok(rr) = send_res else {
                continue;
            };
            if aborted_now() {
                return String::new();
            }
            if rr.response.status().as_u16() >= 400 {
                continue;
            }
            let ctype = rr
                .response
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ctype.contains("text/html") || ctype.contains("xhtml") {
                continue;
            }
            let Some(body_opt) = race_with_stop_or_always_proxy(
                async move {
                    let mut buf = Vec::with_capacity(256);
                    let mut stream = rr.response.bytes_stream();
                    while let Some(item) = stream.next().await {
                        let chunk = item.ok()?;
                        if buf.len().saturating_add(chunk.len()) > MAX_IP_PROBE_BODY_BYTES {
                            return None;
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    String::from_utf8(buf).ok()
                },
                cancel_token,
                shutdown_token,
                is_always_proxy_fn,
            )
            .await
            else {
                return String::new();
            };
            let Some(body) = body_opt else {
                continue;
            };
            if aborted_now() {
                return String::new();
            }
            if let Some(ip) = parse_strict_ip_response(&body) {
                return ip;
            }
        }
        String::new()
    }

    /// Execute a safe-gated reconnect, serializing concurrent triggers and reusing a sibling's
    /// verified IP rotation if one completed while waiting for the lock.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_reconnect(
        &self,
        settings: &AppSettings,
        quotas: &QuotaTracker,
        hooks: &ReconnectHooks,
        trigger_download_id: &str,
        cancel_token: &CancelToken,
        shutdown_token: &CancelToken,
        manual_test: bool,
        probe_url_override: Option<&str>,
    ) -> ReconnectResult {
        let is_stopped =
            || cancel_token.load(Ordering::Relaxed) || shutdown_token.load(Ordering::Relaxed);
        let is_always_proxy_now = || {
            settings.proxy_mode.eq_ignore_ascii_case("always_proxy")
                || hooks.is_always_proxy.as_ref().is_some_and(|f| f())
        };
        let entry_gen = self.success_gen.load(Ordering::Acquire);

        let mut waiter_guard = WaiterGuard::new(&self.state, trigger_download_id);

        // Interruptible lock acquisition so cancel/pause or live always_proxy switch never hangs
        let guard = loop {
            if let Ok(g) = self.exec_lock.try_lock() {
                break g;
            }
            if is_always_proxy_now() {
                drop(waiter_guard);
                return ReconnectResult {
                    ok: false,
                    old_ip: String::new(),
                    new_ip: String::new(),
                    message: "Reconnect skipped in Always Proxy mode".into(),
                };
            }
            if is_stopped() {
                drop(waiter_guard);
                return ReconnectResult {
                    ok: false,
                    old_ip: String::new(),
                    new_ip: String::new(),
                    message: "Reconnect cancelled".into(),
                };
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };

        waiter_guard.disarm();

        if is_always_proxy_now() {
            drop(guard);
            return ReconnectResult {
                ok: false,
                old_ip: String::new(),
                new_ip: String::new(),
                message: "Reconnect skipped in Always Proxy mode".into(),
            };
        }
        if is_stopped() {
            drop(guard);
            return ReconnectResult {
                ok: false,
                old_ip: String::new(),
                new_ip: String::new(),
                message: "Reconnect cancelled".into(),
            };
        }

        if !manual_test
            && self.success_gen.load(Ordering::Acquire) != entry_gen
            && let Some(last) = self.state.lock().last_ok.clone()
            && last.ok
        {
            drop(guard);
            return ReconnectResult {
                ok: true,
                old_ip: last.old_ip,
                new_ip: last.new_ip,
                message: "Public IP was already rotated by a concurrent reconnect".into(),
            };
        }

        let res = self
            .execute_locked(
                settings,
                quotas,
                hooks,
                trigger_download_id,
                cancel_token,
                shutdown_token,
                manual_test,
                probe_url_override,
            )
            .await;
        drop(guard);
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_locked(
        &self,
        settings: &AppSettings,
        quotas: &QuotaTracker,
        hooks: &ReconnectHooks,
        trigger_download_id: &str,
        cancel_token: &CancelToken,
        shutdown_token: &CancelToken,
        manual_test: bool,
        probe_url_override: Option<&str>,
    ) -> ReconnectResult {
        let is_stopped =
            || cancel_token.load(Ordering::Relaxed) || shutdown_token.load(Ordering::Relaxed);
        let is_always_proxy_now = || {
            settings.proxy_mode.eq_ignore_ascii_case("always_proxy")
                || hooks.is_always_proxy.as_ref().is_some_and(|f| f())
        };

        let cmd = settings.reconnect_command.trim();
        if cmd.is_empty() {
            return ReconnectResult {
                ok: false,
                old_ip: String::new(),
                new_ip: String::new(),
                message: "No reconnect command configured".into(),
            };
        }

        // Never run direct reconnect under `always_proxy` mode!
        if is_always_proxy_now() {
            return ReconnectResult {
                ok: false,
                old_ip: String::new(),
                new_ip: String::new(),
                message: "Reconnect skipped in Always Proxy mode".into(),
            };
        }
        if !manual_test && !settings.reconnect_enabled {
            return ReconnectResult {
                ok: false,
                old_ip: String::new(),
                new_ip: String::new(),
                message: "Reconnect fallback is disabled".into(),
            };
        }

        if manual_test {
            let waiters = self.state.lock().waiters.clone();
            let (non_res, res_ids) = (hooks.list_active_transfers)("", &waiters);
            if !non_res.is_empty() || !res_ids.is_empty() {
                return ReconnectResult {
                    ok: false,
                    old_ip: String::new(),
                    new_ip: String::new(),
                    message: "Cannot test reconnect while downloads or extractions are active"
                        .into(),
                };
            }
        }

        if !manual_test
            && let Some(last) = self.state.lock().last_auto_mono
            && last.elapsed().as_secs_f64() < RECONNECT_MIN_INTERVAL_SECONDS
        {
            return ReconnectResult {
                ok: false,
                old_ip: String::new(),
                new_ip: String::new(),
                message: "Reconnect skipped (minimum 60s interval between automatic reconnects)"
                    .into(),
            };
        }

        let mut pending_guard = PendingReconnectGuard::new(&self.pending, hooks, shutdown_token);

        if !manual_test {
            loop {
                if is_always_proxy_now() {
                    return ReconnectResult {
                        ok: false,
                        old_ip: String::new(),
                        new_ip: String::new(),
                        message: "Reconnect aborted (switched to Always Proxy mode)".into(),
                    };
                }
                if is_stopped() {
                    return ReconnectResult {
                        ok: false,
                        old_ip: String::new(),
                        new_ip: String::new(),
                        message: "Reconnect cancelled".into(),
                    };
                }
                let waiters = self.state.lock().waiters.clone();
                let (non_resumable, resumable) =
                    (hooks.list_active_transfers)(trigger_download_id, &waiters);

                if settings.reconnect_wait_for_active {
                    if non_resumable.is_empty() && resumable.is_empty() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }

                if !non_resumable.is_empty() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }

                if !resumable.is_empty() {
                    for rid in &resumable {
                        if !pending_guard.temporarily_paused.contains(rid) {
                            pending_guard.temporarily_paused.push(rid.clone());
                        }
                        (hooks.pause_transfer)(rid);
                    }
                    let unwind_deadline = Instant::now() + Duration::from_secs(3);
                    while Instant::now() < unwind_deadline
                        && !is_stopped()
                        && !is_always_proxy_now()
                    {
                        if !resumable.iter().any(|rid| (hooks.is_transfer_running)(rid)) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    if is_always_proxy_now() {
                        return ReconnectResult {
                            ok: false,
                            old_ip: String::new(),
                            new_ip: String::new(),
                            message: "Reconnect aborted (switched to Always Proxy mode)".into(),
                        };
                    }
                }
                break;
            }
        }

        if is_always_proxy_now() {
            return ReconnectResult {
                ok: false,
                old_ip: String::new(),
                new_ip: String::new(),
                message: "Reconnect aborted (switched to Always Proxy mode)".into(),
            };
        }

        let old_ip = Self::probe_direct_ip_guarded(
            settings,
            probe_url_override,
            Some(hooks),
            Some(cancel_token),
            Some(shutdown_token),
        )
        .await;
        if is_always_proxy_now() {
            return ReconnectResult {
                ok: false,
                old_ip,
                new_ip: String::new(),
                message: "Reconnect aborted (switched to Always Proxy mode)".into(),
            };
        }
        if is_stopped() {
            return ReconnectResult {
                ok: false,
                old_ip,
                new_ip: String::new(),
                message: "Reconnect cancelled".into(),
            };
        }
        if !manual_test {
            self.state.lock().last_auto_mono = Some(Instant::now());
        }

        let (poll_attempts, poll_interval, cmd_timeout) = {
            let st = self.state.lock();
            (st.poll_attempts, st.poll_interval, st.cmd_timeout)
        };

        let mut command = build_shell_command(cmd);
        configure_async_background_command(&mut command);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(unix)]
        command.process_group(0);

        let mut child = match spawn_async_command_retry_busy(&mut command).await {
            Ok(c) => c,
            Err(e) => {
                return ReconnectResult {
                    ok: false,
                    old_ip,
                    new_ip: String::new(),
                    message: format!(
                        "Failed to start reconnect command: {}",
                        redact_proxy_secrets(&e.to_string(), &[])
                    ),
                };
            }
        };
        let pid = child.id().unwrap_or(0);
        if pid != 0 {
            pending_guard.active_child_guard = Some(ChildProcessTreeGuard::attach(pid));
        }
        // Drain stdout & stderr concurrently with 64 KiB cap so verbose scripts never deadlock on pipe buffers
        let mut stdout_task = AbortTaskGuard::new(
            child
                .stdout
                .take()
                .map(|so| drain_async_pipe_bounded(so, RECONNECT_PIPE_CAP_BYTES)),
        );
        let mut stderr_task = AbortTaskGuard::new(
            child
                .stderr
                .take()
                .map(|se| drain_async_pipe_bounded(se, RECONNECT_PIPE_CAP_BYTES)),
        );
        let deadline = Instant::now() + cmd_timeout;

        let exit_status = {
            let sleep_dl = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline));
            tokio::pin!(sleep_dl);
            let mut poll_tick = tokio::time::interval(Duration::from_millis(100));
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if is_always_proxy_now() {
                    if let Some(ref mut g) = pending_guard.active_child_guard {
                        g.terminate_async().await;
                    }
                    pending_guard.active_child_guard = None;
                    let _ = child.wait().await;
                    stdout_task.abort();
                    stderr_task.abort();
                    return ReconnectResult {
                        ok: false,
                        old_ip,
                        new_ip: String::new(),
                        message: "Reconnect aborted (switched to Always Proxy mode)".into(),
                    };
                }
                if is_stopped() {
                    if let Some(ref mut g) = pending_guard.active_child_guard {
                        g.terminate_async().await;
                    }
                    pending_guard.active_child_guard = None;
                    let _ = child.wait().await;
                    stdout_task.abort();
                    stderr_task.abort();
                    return ReconnectResult {
                        ok: false,
                        old_ip,
                        new_ip: String::new(),
                        message: "Reconnect cancelled".into(),
                    };
                }
                tokio::select! {
                    biased;
                    res = child.wait() => match res {
                        Ok(status) => break status,
                        Err(e) => {
                            if let Some(ref mut g) = pending_guard.active_child_guard {
                                g.terminate_async().await;
                            }
                            pending_guard.active_child_guard = None;
                            stdout_task.abort();
                            stderr_task.abort();
                            return ReconnectResult {
                                ok: false,
                                old_ip,
                                new_ip: String::new(),
                                message: format!("Reconnect wait failed: {e}"),
                            };
                        }
                    },
                    _ = &mut sleep_dl => {
                        if let Some(ref mut g) = pending_guard.active_child_guard {
                            g.terminate_async().await;
                        }
                        pending_guard.active_child_guard = None;
                        let _ = child.wait().await;
                        stdout_task.abort();
                        stderr_task.abort();
                        return ReconnectResult {
                            ok: false,
                            old_ip,
                            new_ip: String::new(),
                            message: format!(
                                "Reconnect command timed out after {}s",
                                cmd_timeout.as_secs()
                            ),
                        };
                    },
                    _ = poll_tick.tick() => {}
                }
            }
        };

        let stderr_bytes = match stderr_task.as_mut_handle() {
            Some(t) => match tokio::time::timeout(Duration::from_secs(2), t).await {
                Ok(Ok(bytes)) => {
                    let _ = stderr_task.take();
                    bytes
                }
                Ok(Err(_)) => {
                    let _ = stderr_task.take();
                    Vec::new()
                }
                Err(_) => {
                    stderr_task.abort();
                    if let Some(ref mut g) = pending_guard.active_child_guard {
                        g.terminate_async().await;
                    }
                    Vec::new()
                }
            },
            None => Vec::new(),
        };
        let stdout_bytes = match stdout_task.as_mut_handle() {
            Some(t) => match tokio::time::timeout(Duration::from_secs(2), t).await {
                Ok(Ok(bytes)) => {
                    let _ = stdout_task.take();
                    bytes
                }
                Ok(Err(_)) => {
                    let _ = stdout_task.take();
                    Vec::new()
                }
                Err(_) => {
                    stdout_task.abort();
                    if let Some(ref mut g) = pending_guard.active_child_guard {
                        g.terminate_async().await;
                    }
                    Vec::new()
                }
            },
            None => Vec::new(),
        };
        if let Some(ref mut g) = pending_guard.active_child_guard {
            g.disarm();
        }
        pending_guard.active_child_guard = None;

        if !exit_status.success() {
            let err_buf = if !stderr_bytes.is_empty() {
                stderr_bytes
            } else {
                stdout_bytes
            };
            let tail = redact_proxy_secrets(String::from_utf8_lossy(&err_buf).trim(), &[]);
            let tail_short: String = tail.chars().take(200).collect();
            let detail = if tail_short.is_empty() {
                String::new()
            } else {
                format!(": {tail_short}")
            };
            return ReconnectResult {
                ok: false,
                old_ip,
                new_ip: String::new(),
                message: format!(
                    "Reconnect command exited with code {:?}{detail}",
                    exit_status.code()
                ),
            };
        }

        // Poll for IP rotation (default 6 x 1s)
        let mut new_ip = String::new();
        for p_idx in 0..poll_attempts {
            if is_always_proxy_now() {
                return ReconnectResult {
                    ok: false,
                    old_ip,
                    new_ip: String::new(),
                    message: "Reconnect aborted (switched to Always Proxy mode)".into(),
                };
            }
            if is_stopped() {
                return ReconnectResult {
                    ok: false,
                    old_ip,
                    new_ip: String::new(),
                    message: "Reconnect cancelled".into(),
                };
            }
            let cand = Self::probe_direct_ip_guarded(
                settings,
                probe_url_override,
                Some(hooks),
                Some(cancel_token),
                Some(shutdown_token),
            )
            .await;
            if !cand.is_empty() {
                new_ip = cand;
                if new_ip != old_ip {
                    break;
                }
            }
            if p_idx + 1 < poll_attempts {
                let sleep_end = Instant::now() + poll_interval;
                while Instant::now() < sleep_end && !is_stopped() && !is_always_proxy_now() {
                    let rem = sleep_end.saturating_duration_since(Instant::now());
                    tokio::time::sleep(rem.min(Duration::from_millis(50))).await;
                }
            }
        }

        if !new_ip.is_empty() && new_ip != old_ip {
            clear_dns_cache();
            clear_chrome_tls_hosts();
            clear_http_client_pool();
            quotas.clear_direct_ip_scoped_cooldowns();
            let msg = format!(
                "Reconnected successfully ({} -> {new_ip})",
                if old_ip.is_empty() {
                    "offline"
                } else {
                    &old_ip
                }
            );
            let res_ok = ReconnectResult {
                ok: true,
                old_ip,
                new_ip,
                message: msg,
            };
            if !manual_test {
                self.state.lock().last_ok = Some(res_ok.clone());
                self.success_gen.fetch_add(1, Ordering::Release);
            }
            return res_ok;
        }

        let fail_msg = if !new_ip.is_empty() {
            format!("Public IP did not change after reconnect ({new_ip})")
        } else {
            "Could not verify new public IP after reconnect".into()
        };
        ReconnectResult {
            ok: false,
            old_ip,
            new_ip,
            message: fail_msg,
        }
    }
}

async fn race_with_stop_or_always_proxy<F, T>(
    fut: F,
    cancel_token: Option<&CancelToken>,
    shutdown_token: Option<&CancelToken>,
    is_always_proxy: Option<&AlwaysProxyCheckFn>,
) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    let stopped_now = || {
        cancel_token.is_some_and(|c| c.load(Ordering::Relaxed))
            || shutdown_token.is_some_and(|s| s.load(Ordering::Relaxed))
            || is_always_proxy.is_some_and(|f| f())
    };
    if stopped_now() {
        return None;
    }
    let dummy_cancel = Arc::new(AtomicBool::new(false));
    let dummy_shutdown = Arc::new(AtomicBool::new(false));
    let c_tok = cancel_token.unwrap_or(&dummy_cancel);
    let s_tok = shutdown_token.unwrap_or(&dummy_shutdown);
    let ap_flag = Arc::new(AtomicBool::new(false));
    let watcher = async {
        if let Some(ap_fn) = is_always_proxy {
            loop {
                if ap_fn() {
                    ap_flag.store(true, Ordering::Release);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        } else {
            std::future::pending::<()>().await
        }
    };
    tokio::select! {
        biased;
        _ = watcher => None,
        res = crate::http_engine::wait_or_cancel(
            fut,
            None,
            c_tok,
            s_tok,
            None,
            None,
            Some(&ap_flag),
        ) => match res {
            crate::http_engine::StopOrTimeout::Ready(v) => {
                if stopped_now() { None } else { Some(v) }
            }
            crate::http_engine::StopOrTimeout::Stopped
            | crate::http_engine::StopOrTimeout::TimedOut => None,
        }
    }
}

fn build_shell_command(cmd: &str) -> tokio::process::Command {
    #[cfg(windows)]
    {
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let cmd_exe = std::path::PathBuf::from(sysroot)
            .join("System32")
            .join("cmd.exe");
        let mut c = tokio::process::Command::new(cmd_exe);
        c.raw_arg(format!("/d /s /c \"{cmd}\""));
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = tokio::process::Command::new("/bin/sh");
        c.arg("-c").arg(cmd);
        c
    }
}

/// Parse an IP probe response strictly, rejecting HTML error pages or arbitrary non-IP text.
pub fn parse_strict_ip_response(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.starts_with('<') {
        return None;
    }
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(obj) = json.as_object() {
            for key in ["ip", "origin", "query"] {
                if let Some(raw) = obj.get(key).and_then(|v| v.as_str()) {
                    let first = raw.split(',').next().unwrap_or("").trim();
                    if let Ok(ip) = first.parse::<IpAddr>() {
                        return Some(ip.to_string());
                    }
                }
            }
        }
        return None;
    }
    let first_line = trimmed.lines().next()?.trim();
    first_line.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::database::Database;
    use std::sync::atomic::AtomicUsize;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn strict_ip_parser_accepts_ip_and_rejects_html() {
        assert_eq!(
            parse_strict_ip_response(r#"{"ip":"203.0.113.42"}"#).as_deref(),
            Some("203.0.113.42")
        );
        assert_eq!(
            parse_strict_ip_response("2001:db8::1\n").as_deref(),
            Some("2001:db8::1")
        );
        assert!(parse_strict_ip_response("<html><body>502 Bad Gateway</body></html>").is_none());
        assert!(parse_strict_ip_response("not-an-ip-address").is_none());
    }

    #[tokio::test]
    async fn reconnect_rotates_ip_clears_ip_cooldowns_and_blocks_always_proxy() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("r.db")).unwrap());
        let quotas = QuotaTracker::new(db);
        quotas.set_cooldown("mega", 1800.0, "HTTP 509", true, "direct");
        quotas.set_cooldown("gdrive", 1800.0, "global cap", true, "direct");

        // Spin up local IP echo server returning IP1 first, then IP2
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = calls.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let n = calls_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let ip = if n == 0 {
                    "198.51.100.10"
                } else {
                    "203.0.113.99"
                };
                let body = format!(r#"{{"ip":"{ip}"}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let coord = ReconnectCoordinator::new();
        coord.configure_timings(3, Duration::from_millis(20), Duration::from_secs(5));
        let cancel = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let hooks = ReconnectHooks::default();
        let probe_url = format!("http://127.0.0.1:{port}/ip");

        // Under always_proxy, reconnect MUST refuse
        let ok_cmd = if cfg!(windows) { "exit /b 0" } else { "true" };
        let s_ap = AppSettings {
            proxy_mode: "always_proxy".into(),
            reconnect_enabled: true,
            reconnect_command: ok_cmd.into(),
            ..Default::default()
        };
        let blocked = coord
            .try_reconnect(
                &s_ap,
                &quotas,
                &hooks,
                "",
                &cancel,
                &shutdown,
                false,
                Some(&probe_url),
            )
            .await;
        assert!(!blocked.ok);

        // Normal mode: executes shell command, sees IP rotation, clears IP-scoped cooldown (mega) but keeps global (gdrive)!
        let s_ok = AppSettings {
            proxy_mode: "off".into(),
            reconnect_enabled: true,
            reconnect_command: ok_cmd.into(),
            ..Default::default()
        };
        let ok = coord
            .try_reconnect(
                &s_ok,
                &quotas,
                &hooks,
                "dl1",
                &cancel,
                &shutdown,
                false,
                Some(&probe_url),
            )
            .await;
        assert!(ok.ok, "expected ok, got: {:?}", ok);
        assert_eq!(ok.old_ip, "198.51.100.10");
        assert_eq!(ok.new_ip, "203.0.113.99");
        assert!(quotas.is_route_cooling("mega", "direct").is_none());
        assert!(quotas.is_route_cooling("gdrive", "direct").is_some());

        // Second immediate call must respect 60s minimum interval
        let skipped = coord
            .try_reconnect(
                &s_ok,
                &quotas,
                &hooks,
                "dl2",
                &cancel,
                &shutdown,
                false,
                Some(&probe_url),
            )
            .await;
        assert!(!skipped.ok);
        assert!(skipped.message.contains("60s"));
    }

    #[tokio::test]
    async fn reconnect_raii_guard_cleans_up_on_future_drop_and_drains_large_pipes() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("r_guard.db")).unwrap());
        let quotas = QuotaTracker::new(db);
        let coord = Arc::new(ReconnectCoordinator::new());
        coord.configure_timings(1, Duration::from_millis(10), Duration::from_secs(5));

        let resumed = Arc::new(SyncMutex::new(Vec::<String>::new()));
        let resumed_cb = resumed.clone();
        let hooks = ReconnectHooks {
            list_active_transfers: Arc::new(|_, _| (Vec::new(), vec!["dl_paused".into()])),
            pause_transfer: Arc::new(|_| {}),
            is_transfer_running: Arc::new(|_| true), // Keep unwinding until dropped
            resume_transfers: Arc::new(move |ids| {
                resumed_cb.lock().extend(ids.iter().cloned());
            }),
            is_always_proxy: None,
        };
        let s = AppSettings {
            proxy_mode: "off".into(),
            reconnect_enabled: true,
            reconnect_wait_for_active: false,
            reconnect_command: if cfg!(windows) { "exit /b 0" } else { "true" }.into(),
            ..Default::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));

        // Drop the future mid-execution -> RAII guard MUST clear `pending` and resume paused transfer!
        let _ = tokio::time::timeout(
            Duration::from_millis(120),
            coord.try_reconnect(
                &s, &quotas, &hooks, "trig1", &cancel, &shutdown, false, None,
            ),
        )
        .await;
        assert!(
            !coord.is_pending(),
            "pending flag must clear on future drop"
        );
        assert!(
            coord.state.lock().waiters.is_empty(),
            "waiters must clear on drop"
        );
        assert_eq!(*resumed.lock(), vec!["dl_paused".to_string()]);

        // Verbose reconnect command (>128 KiB stdout+stderr) must not deadlock on pipe buffer
        #[cfg(unix)]
        {
            let coord2 = ReconnectCoordinator::new();
            coord2.configure_timings(1, Duration::from_millis(10), Duration::from_secs(4));
            let s_chatty = AppSettings {
                proxy_mode: "off".into(),
                reconnect_enabled: true,
                reconnect_command: "awk 'BEGIN{for(i=0;i<3000;i++) printf \"0123456789abcdef0123456789abcdef0123456789abcdef\\n\"}' && awk 'BEGIN{for(i=0;i<3000;i++) printf \"ERR0123456789abcdef0123456789abcdef0123456789ab\\n\"}' >&2 && exit 1".into(),
                ..Default::default()
            };
            let res = coord2
                .try_reconnect(
                    &s_chatty,
                    &quotas,
                    &ReconnectHooks::default(),
                    "",
                    &cancel,
                    &shutdown,
                    true,
                    Some("http://127.0.0.1:9/nope"),
                )
                .await;
            assert!(!res.ok);
            assert!(
                res.message.contains("exited with code Some(1)"),
                "expected fast non-zero exit without timeout deadlock, got: {}",
                res.message
            );
        }
    }

    #[tokio::test]
    async fn reconnect_aborts_immediately_on_live_always_proxy_switch_and_clears_caches_on_rotation()
     {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("r_live.db")).unwrap());
        let quotas = QuotaTracker::new(db);

        // 1. Live `is_always_proxy` flip during `wait_for_active` aborts immediately without running command!
        let coord_wait = Arc::new(ReconnectCoordinator::new());
        let live_ap = Arc::new(AtomicBool::new(false));
        let live_ap_cb = live_ap.clone();
        let marker_file = dir.path().join("must_not_exist.txt");
        let cmd_str = format!("echo ran > '{}'", marker_file.display());
        let hooks = ReconnectHooks {
            list_active_transfers: Arc::new(|_, _| (vec!["dl_active".into()], Vec::new())),
            pause_transfer: Arc::new(|_| {}),
            is_transfer_running: Arc::new(|_| false),
            resume_transfers: Arc::new(|_| {}),
            is_always_proxy: Some(Arc::new(move || live_ap_cb.load(Ordering::SeqCst))),
        };
        let s_wait = AppSettings {
            proxy_mode: "off".into(),
            reconnect_enabled: true,
            reconnect_wait_for_active: true,
            reconnect_command: cmd_str,
            ..Default::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));

        let live_ap_flip = live_ap.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            live_ap_flip.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let aborted = coord_wait
            .try_reconnect(
                &s_wait, &quotas, &hooks, "trig", &cancel, &shutdown, false, None,
            )
            .await;
        assert!(!aborted.ok);
        assert!(
            aborted
                .message
                .to_ascii_lowercase()
                .contains("always proxy"),
            "expected always-proxy abort message, got: {}",
            aborted.message
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(
            !marker_file.exists(),
            "reconnect command must never execute after live always_proxy switch"
        );

        // 2. Verified IP rotation clears DNS cache and Chrome-TLS host cache!
        crate::client::mark_chrome_tls_host("reconnect-cache-check.example");
        crate::client::seed_dns_cache_entry_for_test(
            "reconnect-cache-check.example",
            "93.184.216.34".parse().unwrap(),
        );
        assert!(crate::client::is_chrome_tls_host(
            "reconnect-cache-check.example"
        ));
        assert!(crate::client::dns_cache_contains_for_test(
            "reconnect-cache-check.example"
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = calls.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let n = calls_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let ip = if n == 0 {
                    "198.51.100.11"
                } else {
                    "203.0.113.88"
                };
                let body = format!(r#"{{"ip":"{ip}"}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let coord_rot = ReconnectCoordinator::new();
        coord_rot.configure_timings(3, Duration::from_millis(15), Duration::from_secs(5));
        let s_rot = AppSettings {
            proxy_mode: "off".into(),
            reconnect_enabled: true,
            reconnect_command: if cfg!(windows) { "exit /b 0" } else { "true" }.into(),
            ..Default::default()
        };
        let rot_res = coord_rot
            .try_reconnect(
                &s_rot,
                &quotas,
                &ReconnectHooks::default(),
                "dl_rot",
                &cancel,
                &shutdown,
                false,
                Some(&format!("http://127.0.0.1:{port}/ip")),
            )
            .await;
        assert!(rot_res.ok, "expected rotation ok, got: {:?}", rot_res);
        assert!(
            !crate::client::is_chrome_tls_host("reconnect-cache-check.example"),
            "verified IP rotation must clear Chrome-TLS host cache"
        );
        assert!(
            !crate::client::dns_cache_contains_for_test("reconnect-cache-check.example"),
            "verified IP rotation must clear DNS cache"
        );
    }

    #[tokio::test]
    async fn live_always_proxy_switch_kills_running_reconnect_child_and_aborts_stalling_probe() {
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("r_child_ap.db")).unwrap());
        let quotas = QuotaTracker::new(db);
        let cancel = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));

        // 1. Live always_proxy flip during direct IP probe aborts stalling probe immediately
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((sock, _)) = stall_listener.accept().await {
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(sock);
            }
        });
        let probe_ap = Arc::new(AtomicBool::new(false));
        let probe_ap_cb = Arc::clone(&probe_ap);
        let probe_hooks = ReconnectHooks {
            is_always_proxy: Some(Arc::new(move || probe_ap_cb.load(Ordering::SeqCst))),
            ..Default::default()
        };
        let probe_ap_flip = Arc::clone(&probe_ap);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            probe_ap_flip.store(true, Ordering::SeqCst);
        });
        let probe_start = Instant::now();
        let ip = ReconnectCoordinator::probe_direct_ip_guarded(
            &AppSettings::default(),
            Some(&format!("http://127.0.0.1:{stall_port}/stall")),
            Some(&probe_hooks),
            Some(&cancel),
            Some(&shutdown),
        )
        .await;
        assert!(ip.is_empty(), "aborted probe must return empty IP");
        assert!(
            probe_start.elapsed() < Duration::from_secs(2),
            "live always_proxy flip must abort stalling IP probe quickly, took {:?}",
            probe_start.elapsed()
        );

        // 2. Live always_proxy flip while reconnect subprocess is running kills child and aborts
        let ip_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ip_port = ip_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = ip_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"ip":"198.51.100.77"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let child_ap = Arc::new(AtomicBool::new(false));
        let child_ap_cb = Arc::clone(&child_ap);
        let child_hooks = ReconnectHooks {
            is_always_proxy: Some(Arc::new(move || child_ap_cb.load(Ordering::SeqCst))),
            ..Default::default()
        };
        let child_ap_flip = Arc::clone(&child_ap);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(180)).await;
            child_ap_flip.store(true, Ordering::SeqCst);
        });

        let coord = ReconnectCoordinator::new();
        coord.configure_timings(1, Duration::from_millis(20), Duration::from_secs(30));
        let s_cmd = AppSettings {
            proxy_mode: "off".into(),
            reconnect_enabled: true,
            reconnect_command: if cfg!(windows) {
                "ping -n 30 127.0.0.1 >nul".into()
            } else {
                "sleep 30".into()
            },
            ..Default::default()
        };
        let started = Instant::now();
        let res = coord
            .try_reconnect(
                &s_cmd,
                &quotas,
                &child_hooks,
                "dl_child_ap",
                &cancel,
                &shutdown,
                false,
                Some(&format!("http://127.0.0.1:{ip_port}/ip")),
            )
            .await;
        assert!(!res.ok);
        assert!(
            res.message.to_ascii_lowercase().contains("always proxy"),
            "expected always-proxy abort message during child wait, got: {}",
            res.message
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "live always_proxy flip must kill reconnect child quickly instead of waiting 30s, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn probe_direct_ip_caps_oversized_body_and_aborted_pre_exec_does_not_poison_cooldown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Oversized (> 4 KiB) IP probe response is rejected cleanly without OOM
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let big = " ".repeat(8192) + "1.2.3.4";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        big.len(),
                        big
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let settings = AppSettings {
            proxy_mode: "off".into(),
            reconnect_enabled: true,
            reconnect_command: "echo ok".into(),
            ..Default::default()
        };
        let ip = ReconnectCoordinator::probe_direct_ip(
            &settings,
            Some(&format!("http://127.0.0.1:{port}/big")),
        )
        .await;
        assert!(ip.is_empty(), "oversized >4 KiB IP probe must be rejected");

        // 2. Pre-exec abort (cancel during IP probe) MUST NOT stamp `last_auto_mono`
        let dir = tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("r_pre.db")).unwrap());
        let coord = ReconnectCoordinator::new();
        let quotas = QuotaTracker::new(db);
        let cancel = Arc::new(AtomicBool::new(true));
        let shutdown = Arc::new(AtomicBool::new(false));
        let res = coord
            .try_reconnect(
                &settings,
                &quotas,
                &ReconnectHooks::default(),
                "dl_abort_pre",
                &cancel,
                &shutdown,
                false,
                Some(&format!("http://127.0.0.1:{port}/big")),
            )
            .await;
        assert!(!res.ok);
        assert!(
            coord.state.lock().last_auto_mono.is_none(),
            "aborted pre-exec reconnect must not poison 60s cooldown timestamp"
        );
    }
}
