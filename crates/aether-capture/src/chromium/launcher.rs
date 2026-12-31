// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Chromium/Edge process launch, profile/staging lifecycle, proxy relay resolution,
//! CDP target setup, window visibility/headless promotion, and clean teardown.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc};
use url::Url;

use aether_core::fs_io::{safe_replace, safe_rmtree, safe_unlink, win_long_fs_path};
use aether_core::platform::{ChildProcessTreeGuard, kill_process_tree};
use aether_core::proxy::LocalSocksHttpRelay;
use aether_core::security::is_loopback_url;

use crate::cdp::{
    CdpClient, DEFAULT_ISOLATED_WORLD_NAME, fetch_cdp_json_version, read_devtools_active_port,
};
use crate::cookies::StoredCookie;
use crate::js_assets;
use crate::policy::{
    CDP_BLOCKED_AD_URL_PATTERNS, CaptureBrowserKind, CaptureBrowserSpec,
    DEFAULT_CAPTURE_USER_AGENT, build_chromium_launch_args, build_headless_ua_override,
    format_accept_language, offscreen_window_xy, percent_decode_utf8, pick_capture_browser,
    resolve_chromium_capture_root, should_use_hidden_first, validate_capture_target_url,
    validate_chromium_launch_args,
};
use crate::{CaptureError, CaptureEvent};

use super::targets::NonPrimaryBindAction;
use super::{
    CaptureSessionManager, CaptureSessionRequest, LiveBrowserDownload, ManagerShared,
    OpenUrlLaunchSpec, SessionContext, SessionInner, create_private_dir_all,
    is_internal_browser_url,
};

fn clear_primary_target_tracking(
    inner: &mut SessionInner,
    fallback_tid: &str,
) -> (String, Vec<String>) {
    let (old_tid, evict_sids) = inner.targets.clear_primary(fallback_tid);
    inner.evict_session_ids(&evict_sids);
    (old_tid, evict_sids)
}

struct CreatingPrimaryTargetGuard {
    shared: Arc<ManagerShared>,
}

impl Drop for CreatingPrimaryTargetGuard {
    fn drop(&mut self) {
        self.shared.inner.lock().targets.set_creating_primary(false);
    }
}

struct BindingTargetGuard {
    shared: Arc<ManagerShared>,
    target_id: String,
    bind_token: u64,
}

impl Drop for BindingTargetGuard {
    fn drop(&mut self) {
        self.shared
            .inner
            .lock()
            .targets
            .finish_attaching_guard(&self.target_id, self.bind_token);
    }
}

// ---------------------------------------------------------------------------
// Profile liveness, crash-state normalization, staging pruning & containment
// ---------------------------------------------------------------------------

#[cfg(unix)]
pub(super) fn is_proc_stat_zombie(stat_contents: &str) -> bool {
    let Some(rparen) = stat_contents.rfind(')') else {
        return false;
    };
    matches!(
        stat_contents[rparen + 1..].trim_start().as_bytes().first(),
        Some(b'Z' | b'X' | b'x')
    )
}

/// Return true if a live Chromium process currently holds the singleton lock for `profile_dir`.
pub fn is_chromium_profile_live(profile_dir: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let win_lock = profile_dir.join("lockfile");
        if !win_lock.exists() {
            return false;
        }
        match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(win_long_fs_path(&win_lock))
        {
            Ok(_) => false,
            Err(err) => err.kind() != std::io::ErrorKind::NotFound,
        }
    }
    #[cfg(unix)]
    {
        let lock_path = profile_dir.join("SingletonLock");
        let Ok(meta) = fs::symlink_metadata(&lock_path) else {
            return false;
        };
        if !meta.file_type().is_symlink() {
            return false;
        }
        let Ok(target) = fs::read_link(&lock_path) else {
            return false;
        };
        let target_str = target.to_string_lossy();
        let Some(pid_str) = target_str.rsplit('-').next() else {
            return false;
        };
        let Ok(pid) = pid_str.parse::<i32>() else {
            return false;
        };
        // PIDs <= 2 are system/kernel threads on the host (init/kthreadd) and also collide
        // with Flatpak's isolated PID namespace (`SingletonLock -> <host>-2`), never a live
        // host Chromium instance holding our 0o700 user profile lock.
        if pid <= 2 {
            return false;
        }
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
                && is_proc_stat_zombie(&stat)
            {
                return false;
            }
            if let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline"))
                && cmdline.is_empty()
            {
                return false;
            }
            return true;
        }
        // `EPERM` means a process owned by another UID (e.g. root/kernel thread), which cannot
        // hold a Chromium profile lock inside our own `0o700` user directory.
        false
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = profile_dir;
        false
    }
}

/// Mark Chromium's `Default/Preferences` exit state clean (`exit_type = "Normal"`, `exited_cleanly = true`)
/// so the browser never prompts with the "Restore pages?" crash bubble on relaunch.
pub fn normalize_profile_exit_state(profile_dir: &Path) {
    let prefs_path = profile_dir.join("Default").join("Preferences");
    let Ok(raw) = fs::read_to_string(win_long_fs_path(&prefs_path)) else {
        return;
    };
    let Ok(mut data) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    let Some(prof) = data.get_mut("profile").and_then(|v| v.as_object_mut()) else {
        return;
    };
    let mut changed = false;
    if prof.get("exit_type").and_then(|v| v.as_str()) != Some("Normal")
        && prof.contains_key("exit_type")
    {
        prof.insert("exit_type".into(), Value::String("Normal".into()));
        changed = true;
    }
    if prof.get("exited_cleanly").and_then(|v| v.as_bool()) != Some(true)
        && prof.contains_key("exited_cleanly")
    {
        prof.insert("exited_cleanly".into(), Value::Bool(true));
        changed = true;
    }
    if changed && let Ok(serialized) = serde_json::to_string(&data) {
        let tmp_path = prefs_path.with_file_name("Preferences.aether-tmp");
        if fs::write(win_long_fs_path(&tmp_path), serialized).is_ok() {
            let _ = safe_replace(&tmp_path, &prefs_path);
        }
    }
}

/// Delete orphaned staging files older than 1 hour and dead ephemeral `profile-session-*` directories.
pub fn prune_stale_staging_dir(
    staging_dir: &Path,
    active_names: &HashSet<String>,
    live_ephemeral: Option<&Path>,
) {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff = now_secs.saturating_sub(3600);

    if let Ok(entries) = fs::read_dir(staging_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            let base = fname.strip_suffix(".crdownload").unwrap_or(&fname);
            if active_names.contains(&fname) || active_names.contains(base) {
                continue;
            }
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(now_secs);
            if mtime < cutoff {
                let _ = safe_unlink(&p);
            }
        }
    }

    if let Some(root) = staging_dir.parent()
        && let Ok(entries) = fs::read_dir(root)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("profile-session-") {
                continue;
            }
            if live_ephemeral.map(|e| e == p).unwrap_or(false) {
                continue;
            }
            if p.is_dir() && !is_chromium_profile_live(&p) {
                let _ = safe_rmtree(&p);
            }
        }
    }
}

/// Resolve a staging file path ONLY if it is not a symlink and stays strictly inside one of `allowed_roots`.
pub fn resolve_safe_staging_path(file_path_str: &str, allowed_roots: &[&Path]) -> Option<PathBuf> {
    let raw = file_path_str.trim();
    if raw.is_empty() {
        return None;
    }
    let cand = Path::new(raw);
    if let Ok(meta) = fs::symlink_metadata(cand)
        && meta.file_type().is_symlink()
    {
        return None;
    }
    let resolved = if cand.exists() {
        fs::canonicalize(cand).ok()?
    } else {
        let parent = cand.parent()?;
        let fname = cand.file_name()?;
        fs::canonicalize(parent).ok()?.join(fname)
    };
    for root in allowed_roots {
        if let Ok(root_res) = fs::canonicalize(root)
            && resolved != root_res
            && resolved.starts_with(&root_res)
        {
            return Some(resolved);
        }
    }
    None
}

/// Unlink a staging file (and `.crdownload` sibling) only when strictly contained inside `allowed_roots`.
pub fn unlink_safe_staging_file(part_path: &Path, allowed_roots: &[&Path]) {
    let mut cr = part_path.as_os_str().to_os_string();
    cr.push(".crdownload");
    for cand in [part_path.to_path_buf(), PathBuf::from(cr)] {
        let s = cand.to_string_lossy();
        if let Some(safe) = resolve_safe_staging_path(&s, allowed_roots)
            && safe.exists()
        {
            let _ = safe_unlink(&safe);
        }
    }
}

fn should_use_headless_for_hidden(spec: &CaptureBrowserSpec) -> bool {
    if cfg!(windows) {
        return false;
    }
    if spec
        .command
        .first()
        .map(|c| c.to_ascii_lowercase().ends_with(".exe"))
        .unwrap_or(false)
    {
        return false;
    }
    true
}

/// Choose the safe URL to navigate to when promoting a headless session to a visible window.
/// Preserves `current_url` only when it is a valid `http://`/`https://` URL passing
/// `validate_capture_target_url(orig_url, current_url)`; otherwise falls back to `orig_url`.
pub(super) fn resolve_headless_resume_url(orig_url: &str, current_url: &str) -> String {
    let cur = current_url.trim();
    if !cur.is_empty() && validate_capture_target_url(orig_url, cur).is_ok() {
        cur.to_string()
    } else {
        orig_url.trim().to_string()
    }
}

pub(super) fn upstream_socks_relay_sig(host: &str, port: u16, user: &str, pass: &str) -> String {
    json!(["socks5", host, port, user, pass]).to_string()
}

/// Strip any embedded `user:pass@` credentials from a proxy URL so Chromium `--proxy-server`
/// only ever receives `scheme://host:port` (no credential leak into argv and no parser error),
/// returning `(clean_server_arg, username, password)` for CDP `Fetch.authRequired`.
pub(crate) fn split_proxy_url_credentials(
    raw_url: &str,
    fallback_user: &str,
    fallback_pass: &str,
) -> (String, String, String) {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return (
            String::new(),
            fallback_user.to_string(),
            fallback_pass.to_string(),
        );
    }
    if let Ok(parsed) = Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
    {
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host_fmt = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let clean_server = match parsed.port() {
            Some(port) => format!("{scheme}://{host_fmt}:{port}"),
            None => format!("{scheme}://{host_fmt}"),
        };
        let parsed_user = percent_decode_utf8(parsed.username());
        let parsed_pass = parsed
            .password()
            .map(percent_decode_utf8)
            .unwrap_or_default();
        let (user, pass) = if !parsed_user.is_empty() || !parsed_pass.is_empty() {
            (parsed_user, parsed_pass)
        } else {
            (fallback_user.to_string(), fallback_pass.to_string())
        };
        return (clean_server, user, pass);
    }
    (
        trimmed.to_string(),
        fallback_user.to_string(),
        fallback_pass.to_string(),
    )
}

pub(super) fn build_flatpak_run_args(
    root: &Path,
    flatpak_id: &str,
    chrome_args: Vec<String>,
) -> Vec<String> {
    let mut a = vec![
        "run".to_string(),
        "--die-with-parent".to_string(),
        format!("--filesystem={}", root.to_string_lossy()),
        flatpak_id.to_string(),
    ];
    a.extend(chrome_args);
    a
}

// ---------------------------------------------------------------------------
// Core Launch, Navigation, Window Lifecycle & Teardown on CaptureSessionManager
// ---------------------------------------------------------------------------

impl CaptureSessionManager {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn open_url_internal(
        &self,
        mut req: CaptureSessionRequest,
        event_tx: mpsc::UnboundedSender<CaptureEvent>,
        expected_session_seq: Option<u64>,
        expected_cancel_gen: Option<u64>,
        initial_state: &str,
        navigate_url_override: Option<String>,
        seed_cookies: Vec<StoredCookie>,
    ) -> Result<(), CaptureError> {
        let mut clean = req.url.trim().to_string();
        if !clean.is_empty()
            && !clean.contains("://")
            && !clean.starts_with("about:")
            && !clean.starts_with("data:")
            && !clean.starts_with("blob:")
        {
            clean = format!("https://{clean}");
        }
        validate_capture_target_url(&clean, &clean)?;
        let validated_nav_override = navigate_url_override.and_then(|raw_nav| {
            let trimmed = raw_nav.trim().to_string();
            if !trimmed.is_empty()
                && trimmed != clean
                && validate_capture_target_url(&clean, &trimmed).is_ok()
            {
                Some(trimmed)
            } else {
                None
            }
        });
        req.url = clean;

        let my_cancel_gen = {
            let inner = self.shared.inner.lock();
            if inner.shut_down {
                return Err(CaptureError::ShutDown);
            }
            if let Some(exp) = expected_cancel_gen
                && inner.cancel_gen != exp
            {
                return Err(CaptureError::Cancelled);
            }
            inner.cancel_gen
        };

        let browser_spec =
            pick_capture_browser(&req.preferred_browser).ok_or(CaptureError::NoBrowserAvailable)?;

        self.open_url_with_spec(
            req,
            event_tx,
            OpenUrlLaunchSpec {
                my_cancel_gen,
                expected_session_seq,
                initial_state,
                browser_spec,
                capture_root_override: None,
                navigate_url_override: validated_nav_override,
                seed_cookies,
            },
        )
        .await
    }

    pub(super) async fn open_url_with_spec(
        &self,
        req: CaptureSessionRequest,
        event_tx: mpsc::UnboundedSender<CaptureEvent>,
        spec: OpenUrlLaunchSpec<'_>,
    ) -> Result<(), CaptureError> {
        let OpenUrlLaunchSpec {
            my_cancel_gen,
            expected_session_seq,
            initial_state,
            browser_spec,
            capture_root_override,
            navigate_url_override,
            seed_cookies,
        } = spec;
        let orig_url = req.url.clone();
        let nav_url = navigate_url_override
            .as_deref()
            .map(|u| resolve_headless_resume_url(&orig_url, u))
            .unwrap_or_else(|| orig_url.clone());

        let eff_hidden = req.hidden_first
            && !req.unwrap_mode
            && req.auto_advance
            && should_use_hidden_first(&orig_url, "");
        let mut want_headless = eff_hidden && should_use_headless_for_hidden(&browser_spec);

        let _launch_guard = self.shared.launch_lock.lock().await;

        {
            let inner = self.shared.inner.lock();
            if inner.shut_down {
                return Err(CaptureError::ShutDown);
            }
            if inner.cancel_gen != my_cancel_gen {
                return Err(CaptureError::Cancelled);
            }
            if let Some(exp_seq) = expected_session_seq
                && inner.session_seq != exp_seq
            {
                return Err(CaptureError::Cancelled);
            }
        }

        // Resolve Chromium proxy endpoint (reusing existing live SOCKS5h->HTTP relay if upstream matches)
        let target_is_loopback = is_loopback_url(&orig_url);
        let (desired_proxy_endpoint, mut pending_relay, desired_upstream_sig) =
            self.resolve_proxy_endpoint(&req).await?;
        let (mut proxy_server_arg, mut auth_user, mut auth_pass) = desired_proxy_endpoint;
        let mut desired_sig = (
            proxy_server_arg.clone(),
            auth_user.clone(),
            auth_pass.clone(),
            !proxy_server_arg.trim().is_empty() && target_is_loopback,
        );

        // Check if existing Chromium instance needs restart due to proxy or headless-mode mismatch
        let (need_restart_proxy, need_restart_mode) = {
            let inner = self.shared.inner.lock();
            let running = inner.is_running();
            let active_stream = inner.has_active_stream();
            let proxy_diff = running && inner.active_proxy_sig != desired_sig;
            if proxy_diff && active_stream {
                return Err(CaptureError::ProxyRouteBusy(
                    "active Chromium stream on different proxy route".into(),
                ));
            }
            let mode_diff = running && inner.headless_mode != want_headless;
            if mode_diff && active_stream {
                if !inner.headless_mode && want_headless {
                    want_headless = false;
                } else {
                    return Err(CaptureError::ProxyRouteBusy(
                        "active Chromium stream prevents switching headless visibility mode".into(),
                    ));
                }
            }
            (proxy_diff, running && inner.headless_mode != want_headless)
        };

        if need_restart_proxy || need_restart_mode {
            self.export_cookies_persist().await;
            self.terminate_proc(None).await;
        }

        let bpath = browser_spec.command.first().map(Path::new);
        let root = capture_root_override.unwrap_or_else(|| resolve_chromium_capture_root(bpath));
        let bid_clean: String = browser_spec
            .id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let prof_sub = if !bid_clean.is_empty() && bid_clean != "chrome" {
            format!("profile-{bid_clean}")
        } else {
            "profile".into()
        };
        let profile_dir = root.join(&prof_sub);
        let staging_dir = root.join("staging");
        for d in [&root, &profile_dir, &staging_dir] {
            create_private_dir_all(d)?;
        }

        {
            let inner = self.shared.inner.lock();
            let active_names: HashSet<String> = inner
                .live_downloads
                .values()
                .filter_map(|d| {
                    d.part_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                })
                .collect();
            prune_stale_staging_dir(
                &staging_dir,
                &active_names,
                inner.ephemeral_profile_dir.as_deref(),
            );
        }

        // Reset per-session state & allocate next monotonic session_seq
        let (cur_seq, flow_stop, stale_tids, evicted_sids, live_cdp) = {
            let mut inner = self.shared.inner.lock();
            inner.flow_stop.notify_waiters();
            let flow_stop = Arc::new(Notify::new());
            inner.flow_stop = flow_stop.clone();
            inner.event_tx = Some(event_tx);
            if desired_upstream_sig.is_none() {
                inner.relay = None;
                inner.active_upstream_proxy_sig = None;
            }
            inner.active_capture_root = Some(root.clone());
            inner.staging_dir = staging_dir.clone();
            inner.browser_short_name = browser_spec.short_name.clone();
            inner.active_browser_spec = Some(browser_spec.clone());
            inner.active_request = Some(req.clone());
            inner.context = SessionContext {
                orig_url: orig_url.clone(),
                save_dir: req.save_dir.clone(),
                route_id: if req.route.route_id.is_empty() {
                    "direct".into()
                } else {
                    req.route.route_id.clone()
                },
                proxy_url: req.route.proxy_url.clone().unwrap_or_default(),
                auto_advance: req.auto_advance,
                premium_multi_chunk: req.premium_multi_chunk,
            };
            inner.unwrap_mode = req.unwrap_mode;
            inner.skip_preintercept = req.skip_preintercept;
            inner.preintercept_claimed = false;
            inner.session_seq += 1;
            inner.promoting_headless_seq = None;
            // Only preserve `suppress_human_gate_toast_url` across headless->visible promotion;
            // brand-new capture sessions must always notify on human gates.
            if expected_session_seq.is_none() {
                inner.suppress_human_gate_toast_url = None;
            }
            let cur_seq = inner.session_seq;
            inner.in_human_gate = false;
            inner.non_human_gate_ticks = 0;
            inner.recent_requests.clear();
            inner.recent_req_headers.clear();
            inner.last_click_at = None;
            inner.last_post_at = None;
            inner.last_popup_blocked_at = None;
            inner.current_url = nav_url.clone();
            inner.proxy_auth = (auth_user.clone(), auth_pass.clone());
            inner.proxy_auth_attempted.clear();
            inner.countdown_last_val = None;
            inner.countdown_initial_secs = 0;
            inner.countdown_same_ticks = 0;
            inner.flow_step_count = 0;
            inner.popup_retry_count = 0;
            inner.next_poll_interval = Duration::from_millis(850);
            inner.in_progress_ticks = 0;
            inner.stuck_ticks = 0;
            inner.blank_ticks = 0;
            inner.last_observed_url.clear();
            if eff_hidden {
                inner.window_minimized = false;
                inner.window_hidden = true;
            }

            let (stale_tids, evicted_sids) = inner.targets.reset_for_new_session();
            inner.evict_session_ids(&evicted_sids);
            let live_cdp = if inner.is_running() {
                inner.cdp.clone()
            } else {
                None
            };
            (cur_seq, flow_stop, stale_tids, evicted_sids, live_cdp)
        };

        if let Some(ref client) = live_cdp {
            for s in &evicted_sids {
                client.clear_isolated_world_cache(Some(s));
            }
            for st in &stale_tids {
                let _ = client.target_close_target(st);
            }
            if !seed_cookies.is_empty() {
                let _ = client.storage_set_cookies(&seed_cookies).await;
            }
            let nav_focus = !eff_hidden && !self.shared.inner.lock().headless_mode;
            if self.navigate_existing(&nav_url, nav_focus).await {
                if eff_hidden && !want_headless {
                    let tid = self.shared.inner.lock().targets.primary_id().to_string();
                    if !tid.is_empty() {
                        self.hide_window_offscreen(client, &tid).await;
                    }
                } else if !eff_hidden {
                    let mut inner = self.shared.inner.lock();
                    if !inner.headless_mode {
                        inner.window_hidden = false;
                        inner.window_minimized = false;
                    }
                }
                self.emit_activity(true, initial_state, &nav_url, 0, 0, Some(!eff_hidden));
                self.spawn_flow_assistant(cur_seq, flow_stop);
                return Ok(());
            }
            self.terminate_proc(None).await;
        }

        // Clean up any stale/unreaped process state racing `on_ws_disconnect` before spawning Chromium
        self.cleanup_stale_proc_if_any().await;

        // If a restart/cleanup tore down a previously reused relay, spin up a fresh relay now
        if desired_upstream_sig.is_some() && pending_relay.is_none() {
            let (fresh_sig, fresh_relay, _) = match self.resolve_proxy_endpoint(&req).await {
                Ok(triple) => triple,
                Err(err) => {
                    self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                    return Err(err);
                }
            };
            proxy_server_arg = fresh_sig.0.clone();
            auth_user = fresh_sig.1.clone();
            auth_pass = fresh_sig.2.clone();
            desired_sig = (
                proxy_server_arg.clone(),
                auth_user.clone(),
                auth_pass.clone(),
                !proxy_server_arg.trim().is_empty() && target_is_loopback,
            );
            pending_relay = fresh_relay;
        }

        {
            let mut inner = self.shared.inner.lock();
            inner.window_minimized = false;
            inner.window_hidden = eff_hidden;
            inner.headless_mode = want_headless;
            inner.proxy_auth = (auth_user.clone(), auth_pass.clone());
            inner.proxy_auth_attempted.clear();
            if desired_upstream_sig.is_none() {
                inner.relay = None;
                inner.active_upstream_proxy_sig = None;
            }
        }
        self.emit_activity(true, initial_state, &nav_url, 0, 0, Some(!eff_hidden));

        // Check SingletonLock / Windows lockfile; for Flatpak (whose PID namespace collides
        // with host PID 2 in SingletonLock), combine an AetherDL-owned advisory flock on
        // `.aether-profile.lock` with a live `DevToolsActivePort` probe before unlinking locks.
        let lock_file_path = profile_dir.join(".aether-profile.lock");
        let mut profile_lock: Option<fs::File> = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_file_path)
            .ok()
            .and_then(|f| match f.try_lock() {
                Ok(()) => Some(f),
                Err(_) => None,
            });
        let profile_is_live = if profile_lock.is_none() && lock_file_path.exists() {
            true
        } else if browser_spec.kind == CaptureBrowserKind::Flatpak {
            if let Some((dt_port, _)) = read_devtools_active_port(&profile_dir) {
                fetch_cdp_json_version(dt_port, Duration::from_millis(250))
                    .await
                    .is_ok_and(|v| !v.web_socket_debugger_url.is_empty())
            } else {
                false
            }
        } else {
            is_chromium_profile_live(&profile_dir)
        };
        if profile_is_live {
            profile_lock = None;
        }
        if !profile_is_live {
            normalize_profile_exit_state(&profile_dir);
            for lock_name in [
                "SingletonLock",
                "SingletonSocket",
                "SingletonCookie",
                "lockfile",
            ] {
                let lp = profile_dir.join(lock_name);
                if fs::symlink_metadata(&lp).is_ok() {
                    let _ = safe_unlink(&lp);
                }
            }
        }

        // Pass `--remote-debugging-port=0` so Chromium atomically allocates a collision-free
        // loopback port and writes `DevToolsActivePort` (`<port>\n<ws_path>`) into our private
        // `0o700` profile directory (Chrome 159+ only writes `DevToolsActivePort` for port 0,
        // including inside Flatpak).
        let mut ephemeral_dir: Option<PathBuf> = None;
        let launch_profile = if profile_is_live {
            let ep = root.join(format!("profile-session-{}-{cur_seq}", std::process::id()));
            if let Err(err) = create_private_dir_all(&ep) {
                self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                return Err(err.into());
            }
            ephemeral_dir = Some(ep.clone());
            ep
        } else {
            profile_dir.clone()
        };

        let _ = safe_unlink(&launch_profile.join("DevToolsActivePort"));

        let chrome_args = match build_chromium_launch_args(
            &launch_profile,
            0,
            &proxy_server_arg,
            target_is_loopback,
            eff_hidden,
            want_headless,
            None,
            &req.extra_args,
        ) {
            Ok(a) => a,
            Err(err) => {
                if let Some(ep) = ephemeral_dir {
                    let _ = safe_rmtree(&ep);
                }
                self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                return Err(err);
            }
        };

        let (program, full_args) = if browser_spec.kind == CaptureBrowserKind::Flatpak {
            (
                "flatpak".to_string(),
                build_flatpak_run_args(&root, &browser_spec.flatpak_id, chrome_args),
            )
        } else {
            let Some(bin) = browser_spec.command.first().cloned() else {
                if let Some(ep) = ephemeral_dir {
                    let _ = safe_rmtree(&ep);
                }
                self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                return Err(CaptureError::NoBrowserAvailable);
            };
            let mut a: Vec<String> = browser_spec.command.iter().skip(1).cloned().collect();
            a.extend(chrome_args);
            (bin, a)
        };

        let (pid, mut child_handle, mut proc_guard) =
            match spawn_chromium_process(&program, &full_args, eff_hidden) {
                Ok(triple) => triple,
                Err(err) => {
                    drop(profile_lock);
                    if let Some(ep) = ephemeral_dir {
                        let _ = safe_rmtree(&ep);
                    }
                    self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                    return Err(err);
                }
            };
        let mut tracked_pid: Option<u32> = Some(pid);

        // Install `inner.relay` only after fallible pre-launch setup has succeeded.
        if pending_relay.is_some() {
            let mut inner = self.shared.inner.lock();
            inner.relay = pending_relay.take();
            inner.active_upstream_proxy_sig = desired_upstream_sig.clone();
        }

        // Wait up to 10s for Chromium to publish `DevToolsActivePort` and answer `/json/version`,
        // fast-failing immediately if the spawned browser process exits prematurely.
        let connect_result: Result<(CdpClient, String), CaptureError> = async {
            let mut deadline = Instant::now() + Duration::from_secs(10);
            let mut ver_info = None;
            let mut actual_port: u16 = 0;
            let mut dt_expected_path = String::new();
            let mut port_seen_ticks: u32 = 0;
            while Instant::now() < deadline {
                {
                    let inner = self.shared.inner.lock();
                    if inner.shut_down {
                        return Err(CaptureError::ShutDown);
                    }
                    if inner.cancel_gen != my_cancel_gen {
                        return Err(CaptureError::Cancelled);
                    }
                }
                if let Some((dt_port, dt_path)) = read_devtools_active_port(&launch_profile) {
                    actual_port = dt_port;
                    if !dt_path.is_empty() {
                        dt_expected_path = dt_path;
                    }
                    port_seen_ticks = port_seen_ticks.saturating_add(1);
                }
                if actual_port > 0
                    && (!dt_expected_path.is_empty() || port_seen_ticks >= 3)
                    && let Ok(v) =
                        fetch_cdp_json_version(actual_port, Duration::from_millis(500)).await
                    && !v.web_socket_debugger_url.is_empty()
                {
                    ver_info = Some(v);
                    break;
                }
                if let Some(ref mut child) = child_handle
                    && let Some((exited_zero, status)) = child.try_wait_exited()
                {
                    // Re-check DevToolsActivePort + /json/version once in case a launcher exited
                    // cleanly after spawning the real browser process.
                    if let Some((dt_port, dt_path)) = read_devtools_active_port(&launch_profile) {
                        actual_port = dt_port;
                        if !dt_path.is_empty() {
                            dt_expected_path = dt_path;
                        }
                    }
                    if actual_port > 0
                        && let Ok(v) =
                            fetch_cdp_json_version(actual_port, Duration::from_millis(250)).await
                        && !v.web_socket_debugger_url.is_empty()
                    {
                        ver_info = Some(v);
                        break;
                    }
                    if exited_zero {
                        // Clean exit 0 (e.g. Windows Opera `launcher.exe` wrapper detaching
                        // `opera.exe`): drop the reaped wrapper handle and clear the raw PID so
                        // teardown never kills a recycled PID (while keeping our per-session
                        // Win32 Job Object alive to terminate `opera.exe`), and keep polling for
                        // a bounded 3s grace window so the browser can write `DevToolsActivePort`.
                        child_handle = None;
                        tracked_pid = None;
                        proc_guard.clear_pid_keep_job();
                        deadline = deadline.min(Instant::now() + Duration::from_secs(3));
                    } else {
                        return Err(CaptureError::Other(format!(
                            "Capture browser exited prematurely during startup ({status})"
                        )));
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let ver = ver_info.ok_or_else(|| {
                if actual_port == 0 {
                    CaptureError::CdpTimeout(
                        "Chromium DevToolsActivePort (capture browser did not open CDP port)"
                            .into(),
                    )
                } else {
                    CaptureError::CdpTimeout("Chromium DevTools /json/version".into())
                }
            })?;

            let cdp = CdpClient::connect_with_path(
                &ver.web_socket_debugger_url,
                Some(actual_port),
                &dt_expected_path,
                Duration::from_secs(5),
            )
            .await?;
            let clean_ua = if ver.user_agent.is_empty() {
                DEFAULT_CAPTURE_USER_AGENT.to_string()
            } else {
                ver.user_agent.replace("HeadlessChrome/", "Chrome/")
            };
            Ok((cdp, clean_ua))
        }
        .await;

        let (cdp, clean_ua) = match connect_result {
            Ok(pair) => pair,
            Err(err) => {
                {
                    let mut inner = self.shared.inner.lock();
                    inner.relay = None;
                    inner.active_upstream_proxy_sig = None;
                }
                let child = child_handle.take();
                proc_guard.terminate_async().await;
                if let Some(mut ch) = child {
                    tokio::task::spawn_blocking(move || {
                        ch.wait();
                    })
                    .await
                    .ok();
                }
                drop(profile_lock);
                if let Some(ep) = ephemeral_dir {
                    let _ = safe_rmtree(&ep);
                }
                self.emit_idle_if_still_active_session(cur_seq, my_cancel_gen);
                return Err(err);
            }
        };

        let cancelled_after_connect = {
            let mut inner = self.shared.inner.lock();
            inner.pid = tracked_pid;
            inner.child = child_handle;
            inner.proc_guard = Some(proc_guard);
            inner.profile_lock = profile_lock;
            inner.cdp = Some(cdp.clone());
            inner.ephemeral_profile_dir = ephemeral_dir;
            inner.user_agent = clean_ua;
            inner.active_proxy_sig = desired_sig;
            inner.active_upstream_proxy_sig = desired_upstream_sig;
            inner.shut_down || inner.cancel_gen != my_cancel_gen
        };
        if cancelled_after_connect {
            self.terminate_proc(Some(&cdp)).await;
            return Err(CaptureError::Cancelled);
        }

        // Start CDP event pump before enabling domains so no event is lost
        let event_rx = cdp.subscribe();
        self.spawn_cdp_event_pump(cdp.clone(), event_rx);

        // Configure browser-level download & fetch interception
        let init_res: Result<(), CaptureError> = async {
            cdp.browser_set_download_behavior(&staging_dir).await?;
            let handle_auth = !auth_user.is_empty() || !auth_pass.is_empty();
            match cdp.fetch_enable(handle_auth, None).await {
                Ok(_) => self.shared.inner.lock().browser_fetch_enabled = true,
                Err(_) => self.shared.inner.lock().browser_fetch_enabled = false,
            }

            let mut page_targets = Vec::new();
            for attempt in 0..8 {
                let targets = cdp.target_get_targets().await?;
                page_targets = targets
                    .into_iter()
                    .filter(|t| {
                        t.get("type").and_then(|v| v.as_str()) == Some("page")
                            && !is_internal_browser_url(
                                t.get("url").and_then(|v| v.as_str()).unwrap_or(""),
                            )
                    })
                    .collect();
                if !page_targets.is_empty() || attempt >= 7 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }

            let chosen_tid = page_targets
                .iter()
                .find(|t| {
                    t.get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase()
                        .starts_with("about:blank")
                })
                .or_else(|| page_targets.first())
                .and_then(|t| t.get("targetId").and_then(|v| v.as_str()))
                .unwrap_or("")
                .to_string();

            if !chosen_tid.is_empty() {
                self.bind_primary_target(&chosen_tid).await;
            }
            cdp.target_set_discover_targets(true).await?;

            if !seed_cookies.is_empty() {
                let _ = cdp.storage_set_cookies(&seed_cookies).await;
            } else if profile_is_live {
                // When an existing browser holds the persistent capture profile lock and we
                // fell back to an ephemeral profile dir, seed our persisted capture cookies
                // for the target origin so prior login/verification state still carries over.
                let nav_for_cookies = nav_url.clone();
                let fallback_cookies = tokio::task::spawn_blocking(move || {
                    crate::cookies::load_capture_cookies_for_url(&nav_for_cookies)
                })
                .await
                .unwrap_or_default();
                if !fallback_cookies.is_empty() {
                    let _ = cdp.storage_set_cookies(&fallback_cookies).await;
                }
            }

            if !self.navigate_existing(&nav_url, !eff_hidden).await {
                let _create_guard = self.enter_creating_primary_target();
                let (stale_tid, evict_sids) = {
                    let mut inner = self.shared.inner.lock();
                    clear_primary_target_tracking(&mut inner, "")
                };
                for s in &evict_sids {
                    cdp.clear_isolated_world_cache(Some(s));
                }
                let new_tid = cdp.target_create_target("about:blank").await?;
                self.bind_primary_target(&new_tid).await;
                drop(_create_guard);
                if !stale_tid.is_empty() && stale_tid != new_tid {
                    let stale_sid = {
                        let mut inner = self.shared.inner.lock();
                        let s = inner.targets.remove_non_primary(&stale_tid);
                        if let Some(ref sid) = s {
                            inner.evict_session_id(sid);
                        }
                        s
                    };
                    if let Some(ref sid) = stale_sid {
                        cdp.clear_isolated_world_cache(Some(sid));
                    }
                    let _ = cdp.target_close_target(&stale_tid);
                }
                if eff_hidden {
                    self.hide_window_offscreen(&cdp, &new_tid).await;
                }
                let sid = self
                    .shared
                    .inner
                    .lock()
                    .targets
                    .primary_session()
                    .to_string();
                if !sid.is_empty() {
                    cdp.page_navigate(&nav_url, &sid).await?;
                }
            }
            Ok(())
        }
        .await;

        if let Err(err) = init_res {
            self.terminate_proc(Some(&cdp)).await;
            return Err(err);
        }

        if self.shared.inner.lock().cancel_gen != my_cancel_gen {
            self.terminate_proc(Some(&cdp)).await;
            return Err(CaptureError::Cancelled);
        }

        self.spawn_flow_assistant(cur_seq, flow_stop);
        Ok(())
    }

    pub(super) async fn cleanup_stale_proc_if_any(&self) {
        let has_stale = {
            let inner = self.shared.inner.lock();
            inner.pid.is_some()
                || inner.child.is_some()
                || inner.proc_guard.is_some()
                || inner.profile_lock.is_some()
                || inner.cdp.is_some()
                || inner.ephemeral_profile_dir.is_some()
                || inner.relay.is_some()
        };
        if has_stale {
            self.terminate_proc(None).await;
        }
    }

    pub(super) async fn resolve_proxy_endpoint(
        &self,
        req: &CaptureSessionRequest,
    ) -> Result<
        (
            (String, String, String),
            Option<LocalSocksHttpRelay>,
            Option<String>,
        ),
        CaptureError,
    > {
        if let Some((srv, u, p)) = &req.chromium_proxy_endpoint {
            let (clean_srv, clean_u, clean_p) = split_proxy_url_credentials(srv, u, p);
            let low = clean_srv.to_ascii_lowercase();
            // Chromium cannot authenticate SOCKS5 proxies via Fetch.authRequired; route any
            // authenticated SOCKS5 endpoint through our local authenticated HTTP CONNECT relay.
            let is_socks5 = low.starts_with("socks5://")
                || low.starts_with("socks5h://")
                || low.starts_with("socks://");
            if is_socks5 && (!clean_u.is_empty() || !clean_p.is_empty()) {
                let parsed = Url::parse(&clean_srv).map_err(|e| {
                    CaptureError::Other(format!(
                        "Invalid authenticated SOCKS5 endpoint configured for capture browser: {e}"
                    ))
                })?;
                let host_raw = parsed.host_str().unwrap_or("").trim();
                let clean_h = host_raw
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let port = parsed.port().unwrap_or(0);
                if clean_h.is_empty() || port == 0 {
                    return Err(CaptureError::Other(
                        "Invalid authenticated SOCKS5 endpoint configured for capture browser (missing host or port); refusing unauthenticated fallback".into(),
                    ));
                }
                let upstream_sig = upstream_socks_relay_sig(&clean_h, port, &clean_u, &clean_p);
                let reused_sig = {
                    let inner = self.shared.inner.lock();
                    if inner.is_running()
                        && inner.relay.is_some()
                        && inner.active_upstream_proxy_sig.as_deref() == Some(upstream_sig.as_str())
                        && !inner.active_proxy_sig.0.is_empty()
                    {
                        Some((
                            inner.active_proxy_sig.0.clone(),
                            inner.active_proxy_sig.1.clone(),
                            inner.active_proxy_sig.2.clone(),
                        ))
                    } else {
                        None
                    }
                };
                if let Some(existing_sig) = reused_sig {
                    return Ok((existing_sig, None, Some(upstream_sig)));
                }
                let relay = LocalSocksHttpRelay::start(clean_h, port, clean_u, clean_p)
                    .await
                    .map_err(|e| {
                        CaptureError::Launch(format!("Failed starting local SOCKS5 relay: {e}"))
                    })?;
                let sig = split_proxy_url_credentials(&relay.proxy_url, "", "");
                return Ok((sig, Some(relay), Some(upstream_sig)));
            }
            return Ok(((clean_srv, clean_u, clean_p), None, None));
        }
        if req.route.is_direct {
            return Ok(((String::new(), String::new(), String::new()), None, None));
        }
        let mut scheme = req.route.scheme.trim().to_ascii_lowercase();
        let mut host = req
            .route
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let mut port = req.route.port;
        let mut username = req.route.username.clone();
        let mut password = req.route.password.clone();
        if (host.is_empty() || port == 0)
            && let Some(raw_proxy) = req
                .route
                .proxy_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && let Ok(parsed) = Url::parse(raw_proxy)
        {
            let parsed_scheme = parsed.scheme().to_ascii_lowercase();
            if matches!(
                parsed_scheme.as_str(),
                "http" | "https" | "socks5" | "socks5h" | "socks" | "socks4" | "socks4a"
            ) {
                if scheme.is_empty() {
                    scheme = parsed_scheme;
                }
                if host.is_empty()
                    && let Some(h) = parsed.host_str()
                {
                    host = h.trim_start_matches('[').trim_end_matches(']').to_string();
                }
                if port == 0
                    && let Some(p) = parsed.port_or_known_default()
                {
                    port = p;
                }
                if username.is_empty() && !parsed.username().is_empty() {
                    username = percent_decode_utf8(parsed.username());
                }
                if password.is_empty()
                    && let Some(pw) = parsed.password()
                {
                    password = percent_decode_utf8(pw);
                }
            }
        }
        if host.is_empty() || port == 0 {
            return Err(CaptureError::Other(
                "Invalid proxy route configured for capture browser (missing host or port); refusing direct fallback".into(),
            ));
        }
        let has_auth = !username.is_empty() || !password.is_empty();
        if matches!(scheme.as_str(), "socks5" | "socks5h" | "socks") && has_auth {
            let upstream_sig = upstream_socks_relay_sig(&host, port, &username, &password);
            let reused_sig = {
                let inner = self.shared.inner.lock();
                if inner.is_running()
                    && inner.relay.is_some()
                    && inner.active_upstream_proxy_sig.as_deref() == Some(upstream_sig.as_str())
                    && !inner.active_proxy_sig.0.is_empty()
                {
                    Some((
                        inner.active_proxy_sig.0.clone(),
                        inner.active_proxy_sig.1.clone(),
                        inner.active_proxy_sig.2.clone(),
                    ))
                } else {
                    None
                }
            };
            if let Some(existing_sig) = reused_sig {
                return Ok((existing_sig, None, Some(upstream_sig)));
            }
            let relay = LocalSocksHttpRelay::start(host, port, username, password)
                .await
                .map_err(|e| {
                    CaptureError::Other(format!("failed starting SOCKS5 HTTP CONNECT relay: {e}"))
                })?;
            let sig = split_proxy_url_credentials(&relay.proxy_url, "", "");
            return Ok((sig, Some(relay), Some(upstream_sig)));
        }
        let cli_scheme = match scheme.as_str() {
            "socks5" | "socks5h" | "socks" => "socks5",
            "socks4" | "socks4a" => "socks4",
            "https" => "https",
            _ => "http",
        };
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        Ok((
            (
                format!("{cli_scheme}://{host_fmt}:{port}"),
                username,
                password,
            ),
            None,
            None,
        ))
    }

    pub(super) async fn configure_target_session(&self, cdp: &CdpClient, session_id: &str) {
        if cdp.is_closed() || session_id.is_empty() {
            return;
        }
        struct ConfigureSessionGuard {
            shared: Arc<ManagerShared>,
            session_id: String,
            tx: Arc<tokio::sync::watch::Sender<bool>>,
            completed: bool,
        }
        impl Drop for ConfigureSessionGuard {
            fn drop(&mut self) {
                {
                    let mut inner = self.shared.inner.lock();
                    let is_owner = matches!(
                        inner.configured_sessions.get(&self.session_id),
                        Some(Some(cur)) if Arc::ptr_eq(cur, &self.tx)
                    );
                    if is_owner {
                        if self.completed {
                            inner
                                .configured_sessions
                                .insert(self.session_id.clone(), None);
                        } else {
                            inner.configured_sessions.remove(&self.session_id);
                        }
                    }
                }
                let _ = self.tx.send(true);
            }
        }

        let (browser_fetch, handle_auth, headless, ua, need_lang, has_guard, mut cfg_guard) = loop {
            let inflight_rx = {
                let mut inner = self.shared.inner.lock();
                match inner.configured_sessions.get(session_id) {
                    Some(None) => return,
                    Some(Some(tx)) => Some(tx.subscribe()),
                    None => {
                        let (tx, _rx) = tokio::sync::watch::channel(false);
                        let tx = Arc::new(tx);
                        inner
                            .configured_sessions
                            .insert(session_id.to_string(), Some(Arc::clone(&tx)));
                        let guard = ConfigureSessionGuard {
                            shared: Arc::clone(&self.shared),
                            session_id: session_id.to_string(),
                            tx,
                            completed: false,
                        };
                        break (
                            inner.browser_fetch_enabled,
                            !inner.proxy_auth.0.is_empty() || !inner.proxy_auth.1.is_empty(),
                            inner.headless_mode,
                            inner.user_agent.clone(),
                            inner.accept_language.is_empty(),
                            inner.guard_script_ids.contains_key(session_id),
                            guard,
                        );
                    }
                }
            };
            if let Some(mut rx) = inflight_rx {
                let _ = rx.wait_for(|&done| done).await;
                if cdp.is_closed() {
                    return;
                }
            }
        };
        if !browser_fetch {
            let _ = cdp.fetch_enable(handle_auth, Some(session_id)).await;
        }
        let _ = cdp.network_enable(session_id).await;
        let _ = cdp
            .network_set_blocked_urls(CDP_BLOCKED_AD_URL_PATTERNS, session_id)
            .await;
        let _ = cdp.page_enable(session_id).await;

        self.apply_unwrap_flag(cdp, session_id).await;

        if !has_guard {
            let guard_js = js_assets::chromium_new_doc_guard_js();
            if let Ok(ident) = cdp
                .page_add_script_to_evaluate_on_new_document(guard_js, session_id)
                .await
            {
                self.shared
                    .inner
                    .lock()
                    .guard_script_ids
                    .insert(session_id.to_string(), ident);
            }
            let _ = cdp
                .runtime_evaluate(guard_js, None, false, session_id, Duration::from_secs(2))
                .await;
        }

        let _ = cdp
            .emulation_set_focus_emulation_enabled(true, session_id)
            .await;

        if need_lang
            && let Ok(res) = cdp
                .eval_isolated(
                    session_id,
                    "(navigator.languages && navigator.languages.length ? navigator.languages.join(',') : navigator.language) || ''",
                    DEFAULT_ISOLATED_WORLD_NAME,
                    true,
                    Duration::from_secs(1),
                )
                .await
            && let Some(raw_lang) = res.pointer("/result/value").and_then(|v| v.as_str())
            && !raw_lang.trim().is_empty()
        {
            let fmt = format_accept_language(raw_lang);
            if !fmt.is_empty() {
                let mut inner = self.shared.inner.lock();
                if inner.accept_language.is_empty() {
                    inner.accept_language = fmt;
                }
            }
        }

        if headless {
            let (clean_ua, ua_meta) = build_headless_ua_override(&ua);
            let _ = cdp
                .emulation_set_user_agent_override(&clean_ua, Some(ua_meta), session_id)
                .await;
        }
        cfg_guard.completed = true;
    }

    pub(super) async fn apply_unwrap_flag(&self, cdp: &CdpClient, session_id: &str) {
        if cdp.is_closed() || session_id.is_empty() {
            return;
        }
        let (flag, prev_ident, prev_guard) = {
            let mut inner = self.shared.inner.lock();
            (
                inner.unwrap_mode,
                inner.unwrap_flag_script_ids.remove(session_id),
                inner.guard_script_ids.remove(session_id),
            )
        };
        let src = format!(
            "window.__aetherUnwrapMode = {};",
            if flag { "true" } else { "false" }
        );
        for ident in [prev_ident, prev_guard.clone()].into_iter().flatten() {
            let _ = cdp
                .page_remove_script_to_evaluate_on_new_document(&ident, session_id)
                .await;
        }
        if let Ok(ident) = cdp
            .page_add_script_to_evaluate_on_new_document(&src, session_id)
            .await
        {
            self.shared
                .inner
                .lock()
                .unwrap_flag_script_ids
                .insert(session_id.to_string(), ident);
        }
        if prev_guard.is_some()
            && let Ok(gid) = cdp
                .page_add_script_to_evaluate_on_new_document(
                    js_assets::chromium_new_doc_guard_js(),
                    session_id,
                )
                .await
        {
            self.shared
                .inner
                .lock()
                .guard_script_ids
                .insert(session_id.to_string(), gid);
        }
        let _ = cdp
            .runtime_evaluate(&src, None, false, session_id, Duration::from_millis(1500))
            .await;
    }

    fn enter_creating_primary_target(&self) -> CreatingPrimaryTargetGuard {
        self.shared.inner.lock().targets.set_creating_primary(true);
        CreatingPrimaryTargetGuard {
            shared: Arc::clone(&self.shared),
        }
    }

    pub(super) async fn bind_primary_target(&self, target_id: &str) {
        if target_id.is_empty() {
            return;
        }
        let (client, bind_token, evicted_prev_sid) = {
            let mut inner = self.shared.inner.lock();
            let Some(cdp) = inner.cdp.clone() else {
                return;
            };
            // Atomically claim `Primary` + `Attaching(bind_token)` BEFORE awaiting
            // `Target.attachToTarget` so concurrent events or auto-adoption tasks recognize
            // this tab as primary and never attach a duplicate flat CDP session.
            let Some((token, prev_sid)) = inner.targets.begin_primary_bind(target_id) else {
                return;
            };
            if let Some(ref old_s) = prev_sid {
                inner.evict_session_id(old_s);
            }
            (cdp, token, prev_sid)
        };
        if let Some(ref old_s) = evicted_prev_sid {
            client.clear_isolated_world_cache(Some(old_s));
        }
        let _bind_guard = BindingTargetGuard {
            shared: Arc::clone(&self.shared),
            target_id: target_id.to_string(),
            bind_token,
        };
        match client.target_attach_to_target(target_id).await {
            Ok(sid) => {
                let (should_configure, replaced_sid) = {
                    let mut inner = self.shared.inner.lock();
                    if inner.shut_down
                        || !inner
                            .cdp
                            .as_ref()
                            .is_some_and(|c| c.same_connection(&client))
                    {
                        (false, None)
                    } else {
                        let (ok, prev) =
                            inner
                                .targets
                                .finish_primary_bind(target_id, sid.clone(), bind_token);
                        if let Some(ref old_s) = prev {
                            inner.evict_session_id(old_s);
                        }
                        (ok, prev)
                    }
                };
                if let Some(ref old_s) = replaced_sid {
                    client.clear_isolated_world_cache(Some(old_s));
                }
                if should_configure {
                    self.configure_target_session(&client, &sid).await;
                }
            }
            Err(_) => {
                self.shared
                    .inner
                    .lock()
                    .targets
                    .fail_primary_bind(target_id, bind_token);
            }
        }
    }

    pub(super) async fn bind_allowed_target(&self, target_id: &str) {
        if target_id.is_empty() {
            return;
        }
        let (client, action, should_hide_early) = {
            let mut inner = self.shared.inner.lock();
            let Some(cdp) = inner.cdp.clone() else {
                return;
            };
            let action = inner.targets.begin_non_primary_bind(target_id);
            (cdp, action, inner.window_hidden)
        };
        let bind_token = match action {
            NonPrimaryBindAction::Skip => return,
            NonPrimaryBindAction::AlreadyAttached(existing_sid) => {
                self.configure_target_session(&client, &existing_sid).await;
                if should_hide_early {
                    self.hide_window_offscreen(&client, target_id).await;
                }
                return;
            }
            NonPrimaryBindAction::AttachNow(token) => token,
        };
        let _bind_guard = BindingTargetGuard {
            shared: Arc::clone(&self.shared),
            target_id: target_id.to_string(),
            bind_token,
        };
        match client.target_attach_to_target(target_id).await {
            Ok(sid) => {
                let (still_allowed, should_hide, replaced_sid) = {
                    let mut inner = self.shared.inner.lock();
                    if inner.shut_down
                        || !inner
                            .cdp
                            .as_ref()
                            .is_some_and(|c| c.same_connection(&client))
                    {
                        (false, false, None)
                    } else {
                        let (ok, prev) = inner
                            .targets
                            .finish_allowed_attach(target_id, &sid, bind_token);
                        if let Some(ref old_s) = prev {
                            inner.evict_session_id(old_s);
                        }
                        (ok, inner.window_hidden, prev)
                    }
                };
                if let Some(ref old_s) = replaced_sid {
                    client.clear_isolated_world_cache(Some(old_s));
                }
                if !still_allowed {
                    return;
                }
                self.configure_target_session(&client, &sid).await;
                if should_hide {
                    self.hide_window_offscreen(&client, target_id).await;
                }
            }
            Err(_) => {
                let evicted_sid = {
                    let mut inner = self.shared.inner.lock();
                    let s = inner
                        .targets
                        .clear_configured_and_detach_for_token(target_id, bind_token);
                    if let Some(ref sid) = s {
                        inner.evict_session_id(sid);
                    }
                    s
                };
                if let Some(ref sid) = evicted_sid {
                    client.clear_isolated_world_cache(Some(sid));
                }
            }
        }
    }

    pub(super) async fn navigate_existing(&self, url: &str, focus: bool) -> bool {
        let (cdp, mut sid, tid) = {
            let inner = self.shared.inner.lock();
            (
                inner.cdp.clone(),
                inner.targets.primary_session().to_string(),
                inner.targets.primary_id().to_string(),
            )
        };
        let Some(client) = cdp else { return false };
        if client.is_closed() {
            return false;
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
        let old_tid = tid;
        if !sid.is_empty() {
            self.apply_unwrap_flag(&client, &sid).await;
            client.clear_isolated_world_cache(Some(&sid));
            if client.page_navigate(url, &sid).await.is_ok() {
                if focus {
                    self.restore_and_focus_window(&client, &old_tid, &sid, "probing")
                        .await;
                } else {
                    self.hide_window_offscreen(&client, &old_tid).await;
                }
                return true;
            }
        }
        // Hold `creating_primary` and clear primary/old-target tracking BEFORE
        // `Target.createTarget("about:blank")` (even when `sid` was empty) so `targetCreated`
        // events emitted mid-creation never auto-adopt the new tab into a racing duplicate bind.
        let _create_guard = self.enter_creating_primary_target();
        let (cleared_old_tid, evict_sids) = {
            let mut inner = self.shared.inner.lock();
            clear_primary_target_tracking(&mut inner, &old_tid)
        };
        for s in &evict_sids {
            client.clear_isolated_world_cache(Some(s));
        }
        if let Ok(new_tid) = client.target_create_target("about:blank").await {
            self.bind_primary_target(&new_tid).await;
            drop(_create_guard);
            if !cleared_old_tid.is_empty() && cleared_old_tid != new_tid {
                let old_sid = {
                    let mut inner = self.shared.inner.lock();
                    let s = inner.targets.remove_non_primary(&cleared_old_tid);
                    if let Some(ref sid) = s {
                        inner.evict_session_id(sid);
                    }
                    s
                };
                if let Some(ref sid) = old_sid {
                    client.clear_isolated_world_cache(Some(sid));
                }
                let _ = client.target_close_target(&cleared_old_tid);
            }
            let new_sid = self
                .shared
                .inner
                .lock()
                .targets
                .primary_session()
                .to_string();
            if focus {
                self.restore_and_focus_window(&client, &new_tid, &new_sid, "probing")
                    .await;
            } else {
                self.hide_window_offscreen(&client, &new_tid).await;
            }
            if !new_sid.is_empty() {
                return client.page_navigate(url, &new_sid).await.is_ok();
            }
        }
        false
    }

    // -----------------------------------------------------------------------
    // Window visibility, offscreen hide & Linux headless -> visible promotion
    // -----------------------------------------------------------------------

    pub(super) async fn hide_window_offscreen(&self, cdp: &CdpClient, target_id: &str) {
        if self.shared.inner.lock().headless_mode || cdp.is_closed() || target_id.is_empty() {
            return;
        }
        if let Ok(info) = cdp.browser_get_window_for_target(target_id).await
            && let Some(wid) = info.get("windowId").and_then(|v| v.as_i64())
        {
            let _ = cdp
                .browser_set_window_bounds(wid, json!({ "windowState": "normal" }))
                .await;
            let (ox, oy) = offscreen_window_xy();
            let _ = cdp
                .browser_set_window_bounds(
                    wid,
                    json!({ "left": ox, "top": oy, "width": 1040, "height": 760 }),
                )
                .await;
            let mut inner = self.shared.inner.lock();
            inner.window_hidden = true;
            inner.window_minimized = false;
        }
    }

    pub(super) async fn is_window_hidden_or_minimized(
        &self,
        cdp: &CdpClient,
        target_id: &str,
    ) -> bool {
        {
            let inner = self.shared.inner.lock();
            if inner.window_minimized || inner.window_hidden || inner.headless_mode {
                return true;
            }
        }
        if cdp.is_closed() || target_id.is_empty() {
            return false;
        }
        if let Ok(info) = cdp.browser_get_window_for_target(target_id).await
            && let Some(bounds) = info.get("bounds").and_then(|v| v.as_object())
        {
            let st = bounds
                .get("windowState")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if st == "minimized" || st == "hidden" {
                return true;
            }
            let (ox, oy) = offscreen_window_xy();
            let left = bounds.get("left").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let top = bounds.get("top").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            return left < ox + 500 || top < oy + 500;
        }
        false
    }

    async fn restore_target_bounds(
        cdp: &CdpClient,
        tid: &str,
        left: i32,
        top: i32,
        force_reposition: bool,
    ) {
        if let Ok(info) = cdp.browser_get_window_for_target(tid).await
            && let Some(wid) = info.get("windowId").and_then(|v| v.as_i64())
        {
            let (ox, oy) = offscreen_window_xy();
            let bounds = info.get("bounds").and_then(|v| v.as_object());
            let cur_left = bounds
                .and_then(|b| b.get("left"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            let cur_top = bounds
                .and_then(|b| b.get("top"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            let offscreen = cur_left < ox + 500 || cur_top < oy + 500;
            if force_reposition || offscreen {
                let _ = cdp
                    .browser_set_window_bounds(wid, json!({ "windowState": "normal" }))
                    .await;
                let _ = cdp
                    .browser_set_window_bounds(
                        wid,
                        json!({ "left": left, "top": top, "width": 1040, "height": 760 }),
                    )
                    .await;
            } else {
                let _ = cdp
                    .browser_set_window_bounds(wid, json!({ "windowState": "normal" }))
                    .await;
            }
        }
    }

    pub(super) async fn restore_and_focus_window(
        &self,
        cdp: &CdpClient,
        target_id: &str,
        session_id: &str,
        initial_state: &str,
    ) -> bool {
        if self.shared.inner.lock().headless_mode {
            if !self.has_active_stream() {
                return self.promote_headless_to_visible(initial_state).await;
            }
            return false;
        }
        let (was_hidden, other_tids) = {
            let mut inner = self.shared.inner.lock();
            let was = inner.window_hidden;
            inner.window_hidden = false;
            inner.window_minimized = false;
            let others = inner.targets.other_attached_step_targets(target_id);
            (was, others)
        };
        if was_hidden {
            for ot in &other_tids {
                Self::restore_target_bounds(cdp, ot, 160, 110, false).await;
            }
        }
        if !target_id.is_empty() {
            Self::restore_target_bounds(cdp, target_id, 140, 90, was_hidden).await;
        }
        if !session_id.is_empty() {
            let _ = cdp.page_bring_to_front(session_id);
        }
        true
    }

    pub(super) async fn promote_headless_to_visible(&self, initial_state: &str) -> bool {
        struct ClearPromotingGuard {
            shared: Arc<ManagerShared>,
            promote_seq: u64,
        }
        impl Drop for ClearPromotingGuard {
            fn drop(&mut self) {
                let mut inner = self.shared.inner.lock();
                if inner.promoting_headless_seq == Some(self.promote_seq) {
                    inner.promoting_headless_seq = None;
                }
            }
        }

        let (req, nav_override, event_tx, promote_seq, promote_cancel_gen) = {
            let mut inner = self.shared.inner.lock();
            if !inner.headless_mode
                || inner.promoting_headless_seq == Some(inner.session_seq)
                || inner.shut_down
                || inner.has_active_stream()
            {
                return false;
            }
            let Some(mut req) = inner.active_request.clone() else {
                return false;
            };
            let Some(tx) = inner.event_tx.clone() else {
                return false;
            };
            let promote_seq = inner.session_seq;
            inner.promoting_headless_seq = Some(promote_seq);
            inner.flow_stop.notify_waiters();
            let orig_url = if !inner.context.orig_url.trim().is_empty() {
                inner.context.orig_url.clone()
            } else {
                req.url.clone()
            };
            let resume_url = resolve_headless_resume_url(&orig_url, &inner.current_url);
            // Suppress a duplicate `CaptchaRequired` toast when reloading the exact same
            // human-gate URL in the promoted visible browser window.
            if initial_state == "human_gate" && inner.human_gate_notified_seq == promote_seq {
                inner.suppress_human_gate_toast_url = Some(resume_url.clone());
            }
            req.url = orig_url.clone();
            req.hidden_first = false;
            let nav_override = if resume_url != orig_url {
                Some(resume_url)
            } else {
                None
            };
            (req, nav_override, tx, promote_seq, inner.cancel_gen)
        };

        let clear_guard = ClearPromotingGuard {
            shared: self.shared.clone(),
            promote_seq,
        };

        let exported = self.export_cookies_persist().await;
        self.close_internal(true, true, Some(promote_seq)).await;

        drop(clear_guard);

        let still_same = {
            let inner = self.shared.inner.lock();
            inner.session_seq == promote_seq
                && inner.cancel_gen == promote_cancel_gen
                && !inner.shut_down
        };
        if !still_same {
            return false;
        }

        let open_res = Box::pin(self.open_url_internal(
            req,
            event_tx,
            Some(promote_seq),
            Some(promote_cancel_gen),
            initial_state,
            nav_override,
            exported,
        ))
        .await;

        match open_res {
            Ok(()) => true,
            Err(CaptureError::Cancelled | CaptureError::ShutDown) => false,
            Err(_) => {
                self.shared.inner.lock().suppress_human_gate_toast_url = None;
                self.emit_idle_if_still_active_session(promote_seq, promote_cancel_gen);
                false
            }
        }
    }

    pub(super) async fn minimize_window(&self, expected_seq: Option<u64>) {
        let (cdp, tid) = {
            let inner = self.shared.inner.lock();
            if inner.headless_mode {
                return;
            }
            if let Some(exp) = expected_seq
                && inner.session_seq != exp
            {
                return;
            }
            (inner.cdp.clone(), inner.targets.primary_id().to_string())
        };
        let Some(client) = cdp else { return };
        if tid.is_empty() || client.is_closed() {
            return;
        }
        if let Ok(info) = client.browser_get_window_for_target(&tid).await
            && let Some(wid) = info.get("windowId").and_then(|v| v.as_i64())
        {
            let _ = client
                .browser_set_window_bounds(wid, json!({ "windowState": "minimized" }))
                .await;
            let mut inner = self.shared.inner.lock();
            if expected_seq.map(|e| inner.session_seq == e).unwrap_or(true) {
                inner.window_minimized = true;
            }
        }
    }

    pub(super) async fn close_internal(
        &self,
        force: bool,
        skip_cookie_export: bool,
        expected_session_seq: Option<u64>,
    ) {
        let _guard = self.shared.launch_lock.lock().await;
        let cdp = {
            let inner = self.shared.inner.lock();
            if let Some(exp) = expected_session_seq
                && inner.session_seq != exp
            {
                return;
            }
            if !force && inner.has_active_stream() {
                return;
            }
            inner.cdp.clone()
        };
        if !skip_cookie_export {
            self.export_cookies_persist().await;
        }
        let (should_proceed, cdp_now) = {
            let inner = self.shared.inner.lock();
            let seq_ok = expected_session_seq
                .map(|e| inner.session_seq == e)
                .unwrap_or(true);
            let stream_ok = force || !inner.has_active_stream();
            (seq_ok && stream_ok, inner.cdp.clone())
        };
        if !should_proceed {
            return;
        }
        if force {
            let drained: Vec<LiveBrowserDownload> = {
                let mut inner = self.shared.inner.lock();
                inner.live_downloads.drain().map(|(_, d)| d).collect()
            };
            let stage_root = self.shared.inner.lock().staging_dir.clone();
            for d in drained {
                if let Some(ref c) = cdp_now {
                    let _ = c.browser_cancel_download(&d.guid).await;
                }
                unlink_safe_staging_file(&d.part_path, &[stage_root.as_path()]);
            }
        }
        if let Some(ref c) = cdp_now
            && !c.is_closed()
            && c.browser_close().await.is_ok()
        {
            // Allow Chromium to write clean exit_type into Preferences before force-killing
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
        self.terminate_proc(cdp.as_ref()).await;
    }

    pub(super) async fn terminate_proc(&self, expected_cdp: Option<&CdpClient>) {
        let (cdp, pid, child, proc_guard, ephemeral, profile_lock, promoting, drained, stage_root) = {
            let mut inner = self.shared.inner.lock();
            if let Some(exp) = expected_cdp
                && !inner.cdp.as_ref().is_some_and(|c| c.same_connection(exp))
            {
                return;
            }
            inner.flow_stop.notify_waiters();
            let cdp = inner.cdp.take();
            let pid = inner.pid.take();
            let child = inner.child.take();
            let proc_guard = inner.proc_guard.take();
            let ep = inner.ephemeral_profile_dir.take();
            let plock = inner.profile_lock.take();
            inner.relay = None;
            inner.targets.clear_all();
            inner.unwrap_flag_script_ids.clear();
            inner.guard_script_ids.clear();
            for (_, inflight) in inner.configured_sessions.drain() {
                if let Some(tx) = inflight {
                    let _ = tx.send(true);
                }
            }
            inner.in_flight_download_begins.clear();
            inner.pending_download_progress.clear();
            inner.cancelled_download_guids.clear();
            inner.handoff_cancelled_guids.clear();
            inner.browser_fetch_enabled = true;
            inner.last_post_at = None;
            inner.accept_language.clear();
            inner.active_proxy_sig = (String::new(), String::new(), String::new(), false);
            inner.active_upstream_proxy_sig = None;
            inner.proxy_auth = (String::new(), String::new());
            inner.proxy_auth_attempted.clear();
            inner.window_minimized = false;
            inner.window_hidden = false;
            inner.headless_mode = false;
            inner.in_human_gate = false;
            let promoting = inner.promoting_headless_seq == Some(inner.session_seq);
            if !promoting {
                inner.suppress_human_gate_toast_url = None;
            }
            let drained: Vec<LiveBrowserDownload> = if inner.shut_down {
                inner.live_downloads.drain().map(|(_, d)| d).collect()
            } else {
                let incomplete_guids: Vec<String> = inner
                    .live_downloads
                    .iter()
                    .filter(|(_, d)| !d.completed || d.cancelled)
                    .map(|(k, _)| k.clone())
                    .collect();
                incomplete_guids
                    .into_iter()
                    .filter_map(|g| inner.live_downloads.remove(&g))
                    .collect()
            };
            let stage_root = inner.staging_dir.clone();
            (
                cdp, pid, child, proc_guard, ep, plock, promoting, drained, stage_root,
            )
        };

        if let Some(c) = cdp {
            c.close().await;
        }
        for d in drained {
            unlink_safe_staging_file(&d.part_path, &[stage_root.as_path()]);
        }
        if let Some(mut guard) = proc_guard {
            guard.terminate_async().await;
            if let Some(mut ch) = child {
                tokio::task::spawn_blocking(move || {
                    ch.wait();
                })
                .await
                .ok();
            }
        } else if let Some(p) = pid {
            tokio::task::spawn_blocking(move || {
                kill_process_tree(p);
                if let Some(mut ch) = child {
                    ch.wait();
                }
            })
            .await
            .ok();
        } else if let Some(mut ch) = child {
            tokio::task::spawn_blocking(move || {
                ch.wait();
            })
            .await
            .ok();
        }
        drop(profile_lock);
        if let Some(ep) = ephemeral {
            let _ = safe_rmtree(&ep);
        }
        if !promoting {
            self.emit_activity(false, "idle", "", 0, 0, Some(false));
        }
    }
}

// ---------------------------------------------------------------------------
// Cross-platform Chromium Process Spawning (Unix process_group(0) / Win32 SW_SHOWNOACTIVATE)
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub(crate) struct OwnedProcessHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for OwnedProcessHandle {}

#[cfg(windows)]
impl OwnedProcessHandle {
    fn new(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<u32>> {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
        let rc = unsafe { WaitForSingleObject(self.0, 0) };
        if rc != WAIT_OBJECT_0 {
            return Ok(None);
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(self.0, &mut exit_code) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Some(exit_code))
    }

    fn wait(&mut self) {
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        let _ = unsafe { WaitForSingleObject(self.0, 5_000) };
    }
}

#[cfg(windows)]
impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub(crate) enum SpawnedChild {
    Std(std::process::Child),
    #[cfg(windows)]
    WinHandle(OwnedProcessHandle),
}

impl SpawnedChild {
    /// Return `Some((exited_zero, status_desc))` if the child process has exited.
    pub(super) fn try_wait_exited(&mut self) -> Option<(bool, String)> {
        match self {
            Self::Std(child) => match child.try_wait() {
                Ok(Some(status)) => Some((status.success(), status.to_string())),
                _ => None,
            },
            #[cfg(windows)]
            Self::WinHandle(handle) => match handle.try_wait() {
                Ok(Some(code)) => Some((code == 0, format!("exit code: {code}"))),
                _ => None,
            },
        }
    }

    pub(super) fn wait(&mut self) {
        match self {
            Self::Std(child) => {
                let _ = child.wait();
            }
            #[cfg(windows)]
            Self::WinHandle(handle) => {
                handle.wait();
            }
        }
    }
}

fn spawn_chromium_process(
    program: &str,
    args: &[String],
    hidden: bool,
) -> Result<(u32, Option<SpawnedChild>, ChildProcessTreeGuard), CaptureError> {
    if program.contains(['\0', '\r', '\n']) {
        return Err(CaptureError::Launch(
            "Chromium executable path contains disallowed NUL/CR/LF character".into(),
        ));
    }
    validate_chromium_launch_args(args)?;

    #[cfg(windows)]
    {
        if hidden && let Ok(triple) = spawn_windows_noactivate(program, args) {
            return Ok(triple);
        }
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(
            aether_core::platform::CREATE_NO_WINDOW
                | aether_core::platform::CREATE_NEW_PROCESS_GROUP,
        );
        let child = cmd.spawn()?;
        let pid = child.id();
        let guard =
            ChildProcessTreeGuard::attach_windows_handle(pid, child.as_raw_handle() as isize);
        Ok((pid, Some(SpawnedChild::Std(child)), guard))
    }

    #[cfg(unix)]
    {
        let _ = hidden;
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // Place Chromium in its own process group safely (zero `unsafe` `pre_exec`) so
            // `kill_process_tree(pid)` cleanly terminates the browser and all children.
            .process_group(0);
        let child = cmd.spawn()?;
        let pid = child.id();
        let guard = ChildProcessTreeGuard::attach(pid);
        Ok((pid, Some(SpawnedChild::Std(child)), guard))
    }
}

#[cfg(windows)]
fn spawn_windows_noactivate(
    program: &str,
    args: &[String],
) -> Result<(u32, Option<SpawnedChild>, ChildProcessTreeGuard), CaptureError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED, CreateProcessW, PROCESS_INFORMATION,
        ResumeThread, STARTF_USESHOWWINDOW, STARTUPINFOW,
    };

    const SW_SHOWNOACTIVATE: u16 = 4;

    fn quote_win_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
            return arg.to_string();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..(backslashes * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    }

    let mut cmdline = quote_win_arg(program);
    for a in args {
        cmdline.push(' ');
        cmdline.push_str(&quote_win_arg(a));
    }
    let mut wide_cmd: Vec<u16> = OsStr::new(&cmdline)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNOACTIVATE;

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            std::ptr::null(),
            wide_cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(CaptureError::Io(std::io::Error::last_os_error()));
    }
    let pid = pi.dwProcessId;
    // Attach to a dedicated per-session Win32 Job Object BEFORE resuming the primary thread
    // using the live `pi.hProcess` handle directly (avoiding `OpenProcess` races/failures)
    // so even launcher stubs (like Opera `launcher.exe`) propagate job membership to `opera.exe`.
    let guard = ChildProcessTreeGuard::attach_windows_handle(pid, pi.hProcess as isize);
    unsafe {
        let _ = ResumeThread(pi.hThread);
        let _ = CloseHandle(pi.hThread);
    }
    let handle = OwnedProcessHandle::new(pi.hProcess).map(SpawnedChild::WinHandle);
    Ok((pid, handle, guard))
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
    async fn bind_primary_target_preclaims_primary_so_inflight_attached_event_never_marks_grace_or_kills_on_html()
     {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let closed_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let continued_resps = Arc::new(Mutex::new(Vec::<String>::new()));
        let ct_srv = closed_targets.clone();
        let cr_srv = continued_resps.clone();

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
                    "Target.attachToTarget" => {
                        let tid = req["params"]["targetId"].as_str().unwrap_or("");
                        // Real Chromium delivers `Target.attachedToTarget(url="about:blank")`
                        // BEFORE returning the `Target.attachToTarget` JSON-RPC response!
                        let ev = json!({
                            "method": "Target.attachedToTarget",
                            "params": {
                                "sessionId": "SID-PRIMARY",
                                "targetInfo": {
                                    "type": "page",
                                    "targetId": tid,
                                    "url": "about:blank"
                                }
                            }
                        });
                        let _ = ws.send(Message::Text(ev.to_string().into())).await;
                        // Give the CDP event pump time to run `on_target_attached` while
                        // `bind_primary_target` is still awaiting `target_attach_to_target`.
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        let resp = json!({ "id": id, "result": { "sessionId": "SID-PRIMARY" } });
                        let _ = ws.send(Message::Text(resp.to_string().into())).await;
                    }
                    "Target.closeTarget" => {
                        if let Some(t) = req["params"]["targetId"].as_str() {
                            ct_srv.lock().push(t.to_string());
                        }
                        let resp = json!({ "id": id, "result": {} });
                        let _ = ws.send(Message::Text(resp.to_string().into())).await;
                    }
                    "Fetch.continueResponse" => {
                        if let Some(r) = req["params"]["requestId"].as_str() {
                            cr_srv.lock().push(r.to_string());
                        }
                        let resp = json!({ "id": id, "result": {} });
                        let _ = ws.send(Message::Text(resp.to_string().into())).await;
                    }
                    _ => {
                        let resp = json!({ "id": id, "result": {} });
                        let _ = ws.send(Message::Text(resp.to_string().into())).await;
                    }
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/p3-c1-cold-start");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.session_seq = 1;
            inner.headless_mode = true;
            inner.context.orig_url = "https://1fichier.com/?coldstart".into();
        }
        let event_rx = cdp.subscribe();
        mgr.spawn_cdp_event_pump(cdp.clone(), event_rx);

        // Cold start: primary_target_id is initially empty when bind_primary_target runs
        mgr.bind_primary_target("TID-PRIMARY").await;

        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(inner.targets.primary_id(), "TID-PRIMARY");
            assert_eq!(inner.targets.primary_session(), "SID-PRIMARY");
            assert!(inner.targets.is_allowed_page("TID-PRIMARY"));
            assert!(
                !inner.targets.is_grace_popup("TID-PRIMARY"),
                "cold-start primary target MUST NEVER be placed in GracePopup"
            );
        }

        // First HTML response on the primary tab MUST continue normally and NEVER close the tab
        mgr.on_fetch_request_paused(
            &json!({
                "requestId": "REQ-PRIMARY-HTML",
                "frameId": "TID-PRIMARY",
                "resourceType": "Document",
                "responseStatusCode": 200,
                "responseHeaders": [
                    { "name": "Content-Type", "value": "text/html; charset=utf-8" }
                ],
                "request": {
                    "url": "https://1fichier.com/?coldstart",
                    "method": "GET",
                    "headers": {}
                }
            }),
            None,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(
            !closed_targets.lock().contains(&"TID-PRIMARY".to_string()),
            "primary tab MUST NOT be closed on cold-start HTML response"
        );
        assert!(
            continued_resps
                .lock()
                .contains(&"REQ-PRIMARY-HTML".to_string()),
            "primary tab HTML response must continue cleanly"
        );

        cdp.close().await;
    }

    #[tokio::test]
    async fn bind_primary_target_clears_preexisting_grace_and_rolls_back_on_attach_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("");
                let resp = match method {
                    "Target.attachToTarget" => {
                        let tid = req["params"]["targetId"].as_str().unwrap_or("");
                        if tid == "TID-FAIL" {
                            json!({ "id": id, "error": { "code": -32000, "message": "No target" } })
                        } else {
                            json!({ "id": id, "result": { "sessionId": "SID-PRE" } })
                        }
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                let _ = ws.send(Message::Text(resp.to_string().into())).await;
            }
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/p3-c1-rollback");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();

        let mgr = CaptureSessionManager::new();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.headless_mode = true;
            // Simulate an early auto-attach putting TID-PRE into GracePopup before bind
            inner.targets.mark_grace_popup(
                "TID-PRE",
                Instant::now() + Duration::from_secs(6),
                None,
            );
        }

        mgr.bind_primary_target("TID-PRE").await;
        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(inner.targets.primary_id(), "TID-PRE");
            assert_eq!(inner.targets.primary_session(), "SID-PRE");
            assert!(!inner.targets.is_grace_popup("TID-PRE"));
            assert_eq!(inner.targets.eval_failures("TID-PRE"), 0);
        }

        // Failed attach MUST roll back primary_id / primary_session
        {
            let mut inner = mgr.shared.inner.lock();
            inner.targets.mark_grace_popup(
                "TID-FAIL",
                Instant::now() + Duration::from_secs(6),
                None,
            );
        }
        mgr.bind_primary_target("TID-FAIL").await;
        {
            let inner = mgr.shared.inner.lock();
            assert!(
                inner.targets.primary_id().is_empty(),
                "failed attach must roll back primary_id"
            );
            assert!(
                inner.targets.primary_session().is_empty(),
                "failed attach must roll back primary_session"
            );
            assert!(!inner.targets.is_grace_popup("TID-FAIL"));
            assert_eq!(inner.targets.eval_failures("TID-FAIL"), 0);
        }

        cdp.close().await;
    }

    #[tokio::test]
    async fn navigate_existing_clears_old_primary_tracking_before_create_target_when_sid_empty() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let closed_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let saw_clean_state_on_create = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ct_srv = closed_targets.clone();
        let clean_srv = saw_clean_state_on_create.clone();

        let mgr = CaptureSessionManager::new();
        let mgr_srv = mgr.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("");
                let resp = match method {
                    "Target.attachToTarget" => {
                        let tid = req["params"]["targetId"].as_str().unwrap_or("");
                        if tid == "TID-DEAD" {
                            json!({ "id": id, "error": { "code": -32000, "message": "Target gone" } })
                        } else {
                            let ev = json!({
                                "method": "Target.attachedToTarget",
                                "params": {
                                    "sessionId": "SID-FRESH",
                                    "targetInfo": {
                                        "type": "page",
                                        "targetId": tid,
                                        "url": "about:blank"
                                    }
                                }
                            });
                            let _ = ws.send(Message::Text(ev.to_string().into())).await;
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            json!({ "id": id, "result": { "sessionId": "SID-FRESH" } })
                        }
                    }
                    "Target.createTarget" => {
                        {
                            let inner = mgr_srv.shared.inner.lock();
                            let clean = inner.targets.primary_id().is_empty()
                                && inner.targets.primary_session().is_empty()
                                && !inner.targets.is_allowed_page("TID-DEAD")
                                && inner.targets.allowed_step_session("TID-DEAD").is_none()
                                && !inner.targets.is_configured("TID-DEAD")
                                && !inner.targets.has_visited_primary("TID-DEAD")
                                && !inner.targets.is_grace_popup("TID-DEAD")
                                && inner.targets.eval_failures("TID-DEAD") == 0;
                            clean_srv.store(clean, std::sync::atomic::Ordering::SeqCst);
                        }
                        // Even if auto-attach fires BEFORE Target.createTarget returns,
                        // bind_primary_target must still neutralize it completely.
                        let ev = json!({
                            "method": "Target.attachedToTarget",
                            "params": {
                                "sessionId": "SID-AUTO",
                                "targetInfo": {
                                    "type": "page",
                                    "targetId": "TID-FRESH",
                                    "url": "about:blank"
                                }
                            }
                        });
                        let _ = ws.send(Message::Text(ev.to_string().into())).await;
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        json!({ "id": id, "result": { "targetId": "TID-FRESH" } })
                    }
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

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/browser/p3-c1-nav-empty-sid");
        let cdp = CdpClient::connect(&ws_url, Some(port), Duration::from_secs(3))
            .await
            .unwrap();
        {
            let mut inner = mgr.shared.inner.lock();
            inner.cdp = Some(cdp.clone());
            inner.session_seq = 2;
            inner.headless_mode = true;
            inner.targets.set_primary("TID-DEAD", None);
            inner.targets.mark_configured("TID-DEAD");
            inner.targets.mark_visited_primary("TID-DEAD");
        }
        let event_rx = cdp.subscribe();
        mgr.spawn_cdp_event_pump(cdp.clone(), event_rx);

        assert!(
            mgr.navigate_existing("https://example.com/file", false)
                .await
        );
        tokio::time::sleep(Duration::from_millis(40)).await;

        assert!(
            saw_clean_state_on_create.load(std::sync::atomic::Ordering::SeqCst),
            "navigate_existing must clear all old primary tracking BEFORE Target.createTarget even when sid was empty"
        );
        assert!(
            closed_targets.lock().contains(&"TID-DEAD".to_string()),
            "stale dead primary target must still be closed after recreating target"
        );
        {
            let inner = mgr.shared.inner.lock();
            assert_eq!(inner.targets.primary_id(), "TID-FRESH");
            assert_eq!(inner.targets.primary_session(), "SID-FRESH");
            assert!(inner.targets.is_allowed_page("TID-FRESH"));
            assert!(
                !inner.targets.is_grace_popup("TID-FRESH"),
                "recreated primary target must NOT remain in GracePopup"
            );
            assert!(!inner.targets.is_allowed_page("TID-DEAD"));
        }

        cdp.close().await;
    }
}
