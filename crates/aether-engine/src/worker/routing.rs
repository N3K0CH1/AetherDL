// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

impl AetherEngine {
    // ── Route Failover, Reconnect & Cookie Helpers ─────────────────────────

    /// Record a host/route quota cooldown (shared across HTTP `QuotaCooldown` and
    /// `MegaQuotaExceeded`), cooling the base proxy ID once rotating circuit attempts
    /// or total route hops exceed their caps and keeping `last_quota_state` synchronized.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_quota_cooldown_for_route(
        &self,
        q_hk: &str,
        wait_seconds: f64,
        exact: bool,
        reason: &str,
        route: &RouteSpec,
        tried_routes: &mut HashSet<String>,
        route_hops: &mut usize,
        rotating_earliest: &mut RotatingEarliestMap,
        last_quota_state: &mut Option<LastQuotaState>,
    ) -> (f64, String, bool) {
        let mut reset_ts =
            self.quotas
                .set_cooldown(q_hk, wait_seconds, reason, exact, &route.route_id);
        *last_quota_state = Some(LastQuotaState {
            host_key: q_hk.to_string(),
            reset_ts,
            reason: reason.to_string(),
        });
        tried_routes.insert(route.route_id.clone());
        *route_hops += 1;

        let base_pid = base_proxy_id(&route.route_id).to_string();
        let is_rot_circuit = !route.is_direct && route.route_id.contains('#');
        if !route.is_direct && !is_rot_circuit {
            tried_routes.insert(base_pid.clone());
        } else if is_rot_circuit {
            let key = (q_hk.to_string(), base_pid.clone());
            let entry = rotating_earliest.entry(key.clone()).or_insert((
                reset_ts,
                wait_seconds,
                exact,
                reason.to_string(),
            ));
            if reset_ts < entry.0 {
                *entry = (reset_ts, wait_seconds, exact, reason.to_string());
            }
            let rot_attempts = tried_routes
                .iter()
                .filter(|r| **r == base_pid || r.starts_with(&format!("{base_pid}#")))
                .count();
            if rot_attempts >= MAX_ROTATING_PROXY_CIRCUITS || *route_hops > MAX_ROUTE_FAILOVER_HOPS
            {
                self.cool_rotating_base_proxy(
                    q_hk,
                    &base_pid,
                    tried_routes,
                    rotating_earliest,
                    &mut reset_ts,
                    last_quota_state,
                );
            }
        }
        (reset_ts, base_pid, is_rot_circuit)
    }

    /// Check if an alternate route exists after a quota hit; if `!can_hop` on a rotating
    /// proxy circuit whose `base_pid` has not been cooled yet, cool `base_pid` and update
    /// `last_quota_state` consistently so the 500ms quota auto-resume loop cannot spin.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finalize_quota_route_hop(
        &self,
        settings: &AppSettings,
        q_hk: &str,
        orig_url: &str,
        quality_label: &str,
        base_pid: &str,
        is_rot_circuit: bool,
        route_hops: usize,
        tried_routes: &mut HashSet<String>,
        rotating_earliest: &RotatingEarliestMap,
        reset_ts: &mut f64,
        last_quota_state: &mut Option<LastQuotaState>,
    ) -> bool {
        let can_hop = route_hops <= MAX_ROUTE_FAILOVER_HOPS
            && self.has_alternate_route(settings, q_hk, orig_url, quality_label, tried_routes);
        if !can_hop && is_rot_circuit && !tried_routes.contains(base_pid) {
            self.cool_rotating_base_proxy(
                q_hk,
                base_pid,
                tried_routes,
                rotating_earliest,
                reset_ts,
                last_quota_state,
            );
        }
        can_hop
    }

    pub(super) fn cool_rotating_base_proxy(
        &self,
        q_hk: &str,
        base_pid: &str,
        tried_routes: &mut HashSet<String>,
        rotating_earliest: &RotatingEarliestMap,
        reset_ts: &mut f64,
        last_quota_state: &mut Option<LastQuotaState>,
    ) {
        tried_routes.insert(base_pid.to_string());
        let key = (q_hk.to_string(), base_pid.to_string());
        if let Some((min_reset, min_wait, min_exact, min_msg)) =
            rotating_earliest.get(&key).cloned()
        {
            let rem = (min_reset - unix_now_f64()).max(5.0).min(min_wait.max(5.0));
            *reset_ts = self
                .quotas
                .set_cooldown(q_hk, rem, &min_msg, min_exact, base_pid);
            *last_quota_state = Some(LastQuotaState {
                host_key: q_hk.to_string(),
                reset_ts: *reset_ts,
                reason: min_msg,
            });
        }
    }

    pub(crate) fn has_alternate_route(
        &self,
        settings: &AppSettings,
        host_key: &str,
        url: &str,
        quality_label: &str,
        tried_routes: &HashSet<String>,
    ) -> bool {
        match self.proxies.pick_route(
            settings,
            &self.quotas,
            url,
            host_key,
            quality_label,
            tried_routes,
            None,
        ) {
            Ok(cand) => {
                if tried_routes.contains(&cand.route_id) {
                    return false;
                }
                if cand.is_direct
                    && !host_key.is_empty()
                    && self
                        .quotas
                        .is_route_cooling(host_key, &cand.route_id)
                        .is_some()
                {
                    return false;
                }
                true
            }
            Err(_) => false,
        }
    }

    pub(super) fn prepare_item_for_route_hop(
        &self,
        download_id: &str,
        run_id: u64,
        orig_url: &str,
        is_debrid: bool,
    ) {
        let mut stale_part: Option<PathBuf> = None;
        {
            let mut map = self.downloads.write();
            if self.is_current_worker(download_id, run_id)
                && let Some(it) = map.get_mut(download_id)
            {
                if !it.resolved_url.is_empty()
                    && !it.resolved_url.starts_with("mega-node://")
                    && !it.resolved_url.starts_with("torrent-")
                {
                    it.etag.clear();
                    it.last_modified.clear();
                    if it.quality_label != "Captured"
                        && !it.engine.eq_ignore_ascii_case("webkit")
                        && (is_file_host(orig_url) || is_debrid)
                    {
                        it.resolved_url.clear();
                    }
                }
                if !it.chunks.is_empty() {
                    it.supports_range = true;
                }
                if !it.supports_range && it.chunks.is_empty() {
                    let target = PathBuf::from(&it.save_dir).join(sanitize_filename(&it.filename));
                    stale_part = Some(part_path(&target));
                    it.downloaded_bytes = 0;
                    it.chunks.clear();
                }
                self.persist_download(it, false);
            }
        }
        if let Some(sp) = stale_part
            && win_long_fs_path(&sp).exists()
        {
            let _ = safe_unlink(&sp);
        }
    }

    pub(super) fn safe_reconnect_eligible(
        &self,
        settings: &AppSettings,
        host_key: &str,
        url: &str,
    ) -> bool {
        settings.reconnect_enabled
            && !settings.reconnect_command.trim().is_empty()
            && !settings.proxy_mode.eq_ignore_ascii_case("always_proxy")
            && !is_loopback_url(url)
            && (host_key.is_empty() || is_ip_scoped_quota_host(host_key))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn trigger_worker_reconnect(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        settings: &AppSettings,
        host_key: &str,
        orig_url: &str,
        is_debrid: bool,
        non_ip_locked: bool,
        tried_routes: &mut HashSet<String>,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> bool {
        let is_stopped = || {
            // Load `cancel_token` strictly BEFORE `shutting_down`.
            let cancelled = cancel_token.load(Ordering::Acquire);
            cancelled
                || pause_token.load(Ordering::Acquire)
                || self.shutting_down.load(Ordering::Acquire)
                || !self.is_current_worker(download_id, run_id)
        };
        if is_stopped() {
            return false;
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let w_eng = Arc::clone(self);
        let w_id = download_id.to_string();
        let w_cancel = Arc::clone(cancel_token);
        let w_pause = Arc::clone(pause_token);
        let w_cn = Arc::clone(cancel_notify);
        let w_pn = Arc::clone(pause_notify);
        let w_out = Arc::clone(&stop_flag);
        let watcher_guard = AbortOnDrop(tokio::spawn(async move {
            loop {
                let cn_fut = w_cn.notified();
                let pn_fut = w_pn.notified();
                tokio::pin!(cn_fut);
                tokio::pin!(pn_fut);
                cn_fut.as_mut().enable();
                pn_fut.as_mut().enable();
                let cancelled = w_cancel.load(Ordering::Acquire);
                if cancelled
                    || w_pause.load(Ordering::Acquire)
                    || w_eng.shutting_down.load(Ordering::Acquire)
                    || !w_eng.is_current_worker(&w_id, run_id)
                {
                    w_out.store(true, Ordering::Release);
                    break;
                }
                tokio::select! {
                    biased;
                    _ = cn_fut => {}
                    _ = pn_fut => {}
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                }
            }
        }));

        let hooks = self.build_reconnect_hooks();
        let res = self
            .reconnect
            .try_reconnect(
                settings,
                &self.quotas,
                &hooks,
                download_id,
                &stop_flag,
                &self.shutting_down,
                false,
                None,
            )
            .await;
        drop(watcher_guard);

        if res.ok {
            if is_stopped() {
                return false;
            }
            for direct_id in DUAL_STACK_DIRECT_IDS {
                tried_routes.remove(*direct_id);
            }
            if !non_ip_locked {
                self.prepare_item_for_route_hop(download_id, run_id, orig_url, is_debrid);
            }
            self.emit_toast(
                "info",
                "IP Reconnected",
                format!("{} — retrying {host_key}", res.message),
                false,
                "",
            );
            true
        } else {
            false
        }
    }

    pub(crate) fn pause_item_on_quota(
        &self,
        download_id: &str,
        run_id: u64,
        host_key: &str,
        fallback_reset_ts: f64,
        reason: &str,
    ) {
        let settings = self.settings.read().clone();
        let all_candidates = self.proxies.candidate_route_ids(&settings);

        let (updated, shutting_down) = {
            let mut map = self.downloads.write();
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if let Some(it) = map.get_mut(download_id) {
                if !self.is_current_worker(download_id, run_id)
                    || matches!(
                        it.status,
                        DownloadStatus::Completed | DownloadStatus::Queued
                    )
                    || (it.status == DownloadStatus::Extracting && shutting_down)
                {
                    return;
                }
                let eff_hk = if !host_key.is_empty() {
                    host_key.to_string()
                } else if !it.host_key.is_empty() {
                    it.host_key.clone()
                } else {
                    let target_url = if it.resolved_url.starts_with("http://")
                        || it.resolved_url.starts_with("https://")
                    {
                        it.resolved_url.as_str()
                    } else {
                        it.url.as_str()
                    };
                    let h1 = host_key_from_url(target_url);
                    if h1.is_empty() {
                        host_key_from_url(&it.url)
                    } else {
                        h1
                    }
                };
                let (routes, fail_closed) =
                    Self::effective_quota_routes_for_item(&settings, &all_candidates, it, &eff_hk);
                let earliest = if !eff_hk.is_empty() && !fail_closed && !routes.is_empty() {
                    let e = self.quotas.get_earliest_cooldown(&eff_hk, &routes);
                    if e > 0.0 { e } else { fallback_reset_ts }
                } else {
                    fallback_reset_ts
                };

                it.status = DownloadStatus::Paused;
                it.speed_bps = 0.0;
                it.upload_bps = 0.0;
                it.eta_seconds = 0;
                if !host_key.is_empty() {
                    it.host_key = host_key.to_string();
                } else if it.host_key.is_empty() && !eff_hk.is_empty() {
                    it.host_key = eff_hk;
                }
                it.quota_reset_at = earliest;
                it.error = self.redact_error(reason, None);
                self.persist_download(it, false);
                (true, shutting_down)
            } else {
                (false, shutting_down)
            }
        };
        if updated && !shutting_down {
            self.emit_downloads_updated(true);
        }
    }

    pub(crate) fn mark_item_paused_if_current(&self, download_id: &str, run_id: u64) {
        let (updated, shutting_down) = {
            let mut map = self.downloads.write();
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if let Some(it) = map.get_mut(download_id) {
                if !self.is_current_worker(download_id, run_id)
                    || matches!(
                        it.status,
                        DownloadStatus::Completed | DownloadStatus::Queued
                    )
                    || (it.status == DownloadStatus::Extracting && shutting_down)
                {
                    return;
                }
                it.status = DownloadStatus::Paused;
                it.speed_bps = 0.0;
                it.upload_bps = 0.0;
                it.eta_seconds = 0;
                self.persist_download(it, false);
                (true, shutting_down)
            } else {
                (false, shutting_down)
            }
        };
        if updated && !shutting_down {
            self.emit_downloads_updated(true);
        }
    }

    #[cfg(test)]
    pub(super) fn mark_item_failed_if_current(
        &self,
        download_id: &str,
        run_id: u64,
        err_msg: &str,
    ) {
        self.mark_item_failed_if_current_ex(download_id, run_id, err_msg, false);
    }

    pub(super) fn mark_item_failed_if_current_ex(
        &self,
        download_id: &str,
        run_id: u64,
        err_msg: &str,
        suppress_notification: bool,
    ) {
        let (updated, shutting_down, failed_filename) = {
            let mut map = self.downloads.write();
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if let Some(it) = map.get_mut(download_id) {
                if !self.is_current_worker(download_id, run_id)
                    || matches!(
                        it.status,
                        DownloadStatus::Completed | DownloadStatus::Queued | DownloadStatus::Paused
                    )
                    || (it.status == DownloadStatus::Extracting && shutting_down)
                {
                    return;
                }
                if shutting_down {
                    it.status = DownloadStatus::Paused;
                    it.speed_bps = 0.0;
                    it.upload_bps = 0.0;
                    it.eta_seconds = 0;
                } else {
                    it.status = DownloadStatus::Failed;
                    it.speed_bps = 0.0;
                    it.upload_bps = 0.0;
                    it.eta_seconds = 0;
                    it.error = err_msg.to_string();
                }
                let fname = it.filename.clone();
                self.persist_download(it, false);
                (true, shutting_down, fname)
            } else {
                (false, shutting_down, String::new())
            }
        };
        if updated && !shutting_down {
            self.emit_downloads_updated(true);
            if !suppress_notification {
                let body = if err_msg.is_empty() {
                    failed_filename
                } else {
                    format!("{failed_filename}: {err_msg}")
                };
                self.emit_notification("Download Failed", body);
            }
        }
    }

    /// Load an RFC 6265-scoped `Cookie` header for `url`.
    /// ALWAYS loads `capture-cookies.txt` (when present) and merges it with desktop browser /
    /// custom `cookies.txt` cookies even when `is_captured == false` so Cloudflare `cf_clearance`
    /// and host login sessions solved once in Capture Browser are automatically reused on
    /// subsequent normal downloads, expired-URL re-resolutions, and LinkGrabber probes.
    pub(crate) async fn load_cookie_header_for_url(
        &self,
        url: &str,
        is_captured: bool,
        settings: &AppSettings,
    ) -> Option<String> {
        let url_s = url.to_string();
        let browser = if is_captured {
            String::new()
        } else {
            settings.cookies_browser.clone()
        };
        let custom = if is_captured || settings.cookies_file.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(settings.cookies_file.trim()))
        };
        tokio::task::spawn_blocking(move || {
            let capture_cks = load_capture_cookies();
            let browser_cks = if !browser.is_empty() && browser != "none" {
                load_browser_cookies(&browser, custom.as_deref(), Some(&url_s)).unwrap_or_default()
            } else {
                Vec::new()
            };
            merge_and_format_cookie_header(capture_cks, browser_cks, &url_s)
        })
        .await
        .ok()
        .flatten()
    }

    /// Attach an RFC 6265-scoped `Cookie` header to `extra_headers` after optional
    /// `resolve_file_host()` rewriting. When `target_url != initial_target_url`, discards
    /// `initial_cookie` and reloads cookies scoped specifically for `target_url` so
    /// filehoster or `Secure` cookies are never leaked cross-site or over an HTTP downgrade.
    pub(crate) async fn attach_post_resolution_cookie(
        &self,
        extra_headers: &mut HashMap<String, String>,
        initial_target_url: &str,
        target_url: &str,
        initial_cookie: Option<String>,
        is_captured: bool,
        settings: &AppSettings,
    ) {
        if extra_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("cookie"))
        {
            return;
        }
        let scoped_cookie = if target_url != initial_target_url {
            self.load_cookie_header_for_url(target_url, is_captured, settings)
                .await
        } else {
            initial_cookie
        };
        if let Some(ck) = scoped_cookie
            && !ck.is_empty()
        {
            extra_headers.insert("Cookie".into(), ck);
        }
    }

    pub(crate) fn build_resolver_context(
        &self,
        settings: &AppSettings,
        route: &RouteSpec,
        cookie_header: Option<String>,
        raise_on_cooldown: bool,
    ) -> ResolverContext {
        let always_proxy = settings.proxy_mode.eq_ignore_ascii_case("always_proxy");
        let bypass_debrid = settings.proxy_bypass_debrid;
        let proxy_required_check: Option<aether_resolvers::ProxyRequiredCheck> = if always_proxy {
            Some(Arc::new(move |target: &str| {
                if is_loopback_url(target) {
                    return false;
                }
                if bypass_debrid && is_debrid_cdn_url(target) {
                    return false;
                }
                true
            }))
        } else {
            None
        };

        ResolverContext {
            settings: settings.clone(),
            proxy_url: route.proxy_url.clone(),
            local_address: route.local_address.clone(),
            cookie_header,
            allow_direct_ftp: !always_proxy,
            allow_magnet_cache: true,
            debrid_only: false,
            raise_on_cooldown,
            proxy_required_check,
        }
    }
}
