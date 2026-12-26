// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

impl AetherEngine {
    // ── Per-Engine Execution Helpers ───────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_http_hop(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        item: &DownloadItem,
        settings: &AppSettings,
        route: &RouteSpec,
        eff_hk: &str,
        mut is_debrid: bool,
        is_captured: bool,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> NetResult<PathBuf> {
        let mut target_url = if !item.resolved_url.is_empty()
            && (item.resolved_url.starts_with("http://")
                || item.resolved_url.starts_with("https://"))
        {
            item.resolved_url.clone()
        } else {
            item.url.clone()
        };
        let initial_target_url = target_url.clone();
        let mut extra_headers = item.extra_headers.clone();
        let mut filename = item.filename.clone();
        let mut total_bytes = item.total_bytes;
        let mut supports_range = item.supports_range;
        let mut host_key = eff_hk.to_string();

        // 1. Load cookies: capture-cookies.txt fast-path for Captured items, else desktop browser
        let has_cookie_hdr = extra_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("cookie"));
        let loaded_cookie = if !has_cookie_hdr {
            self.load_cookie_header_for_url(&target_url, is_captured, settings)
                .await
        } else {
            None
        };

        // 2. Resolve unresolved filehoster / debrid links on the active route
        let needs_resolve = !is_captured
            && (item.resolved_url.is_empty()
                || (item.resolved_url == item.url && is_file_host(&item.url)));
        if needs_resolve && is_file_host(&item.url) {
            let ctx = self.build_resolver_context(
                settings,
                route,
                loaded_cookie.clone(),
                true,
            );
            match resolve_file_host(&item.url, &ctx).await {
                Ok(Some(resolved_items)) => {
                    if let Some(best) = resolved_items.iter().find(|g| g.status == "ready") {
                        if !best.resolved_url.is_empty() {
                            target_url = best.resolved_url.clone();
                        }
                        if best.size_bytes > 0 {
                            total_bytes = best.size_bytes;
                        }
                        supports_range = best.supports_range;
                        if !best.filename.is_empty()
                            && (filename.is_empty()
                                || filename == "download"
                                || (filename.starts_with("download (") && filename.ends_with(')'))
                                || filename == sanitize_filename(&item.url))
                        {
                            filename = best.filename.clone();
                        }
                        if !best.host_key.is_empty() {
                            host_key = best.host_key.clone();
                        }
                        if best.speed_tier == "debrid" || is_debrid_cdn_url(&target_url) {
                            is_debrid = true;
                        }
                        for (k, v) in &best.extra_headers {
                            extra_headers.insert(k.clone(), v.clone());
                        }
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
                        {
                            let mut map = self.downloads.write();
                            let save_dir_path = PathBuf::from(&item.save_dir);
                            let dir_key =
                                normalized_save_dir_key_cached(&mut dir_cache, &item.save_dir);
                            let cur_name_key = normalized_filename_key(&filename);
                            let collides_with_other = map.values().any(|other| {
                                other.id != download_id
                                    && normalized_save_dir_key_cached(
                                        &mut dir_cache,
                                        &other.save_dir,
                                    ) == dir_key
                                    && normalized_filename_key(&other.filename) == cur_name_key
                            });
                            if collides_with_other {
                                let occupied: HashSet<String> = map
                                    .values()
                                    .filter(|other| {
                                        other.id != download_id
                                            && normalized_save_dir_key_cached(
                                                &mut dir_cache,
                                                &other.save_dir,
                                            ) == dir_key
                                    })
                                    .map(|other| normalized_filename_key(&other.filename))
                                    .collect();
                                filename = unique_filename_avoiding_set(
                                    &save_dir_path,
                                    &filename,
                                    &occupied,
                                );
                            }
                            if self.is_current_worker(download_id, run_id)
                                && let Some(it) = map.get_mut(download_id)
                            {
                                it.resolved_url = target_url.clone();
                                it.filename = filename.clone();
                                it.total_bytes = total_bytes;
                                it.supports_range = supports_range;
                                it.host_key = host_key.clone();
                                if is_debrid {
                                    it.quality_label = "Debrid Direct".into();
                                }
                                it.extra_headers = extra_headers.clone();
                                self.persist_download(it, false);
                            }
                        }
                    } else if let Some(err_item) = resolved_items.first() {
                        return Err(NetError::Other(err_item.error.clone()));
                    }
                }
                Err(ResolverError::HostCooldownDetected {
                    wait_seconds,
                    message,
                    exact,
                    ..
                }) => {
                    return Err(NetError::QuotaCooldown {
                        wait_seconds: wait_seconds as f64,
                        exact,
                        reason: message,
                    });
                }
                Err(ResolverError::BlockedInternal(msg)) => {
                    return Err(NetError::permanent_http(403, msg));
                }
                Err(ResolverError::ProxyRequired(msg)) => {
                    return Err(NetError::ProxyTransport(msg));
                }
                Err(ResolverError::Other(msg)) => {
                    let clean_msg = self.redact_error(&msg, Some(&route.password));
                    debug!(id = %download_id, error = %clean_msg, "Filehoster pre-resolution fell back to direct URL");
                }
                Ok(None) => {}
            }
        }

        // Attach RFC 6265-scoped cookie if still absent after resolution.
        // If `resolve_file_host()` changed `target_url` (e.g., to a Debrid CDN, third-party
        // mirror, or HTTP downgrade), discard `loaded_cookie` and reload cookies scoped for the
        // resolved `target_url` so filehoster/`Secure` cookies never leak cross-site.
        self.attach_post_resolution_cookie(
            &mut extra_headers,
            &initial_target_url,
            &target_url,
            loaded_cookie,
            is_captured,
            settings,
        )
        .await;

        let quota_batcher = Arc::new(QuotaBatcher::new(
            host_key.clone(),
            Arc::clone(&self.quotas),
        ));
        let prev_dl_bytes = Arc::new(AtomicU64::new(item.downloaded_bytes));
        let last_db_flush = Arc::new(Mutex::new(Instant::now()));

        let on_progress: ProgressCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            let qb = Arc::clone(&quota_batcher);
            let prev = Arc::clone(&prev_dl_bytes);
            let db_flush = Arc::clone(&last_db_flush);
            Arc::new(move |upd: ProgressUpdate| {
                if upd.downloaded_bytes == 0 {
                    prev.store(0, Ordering::Relaxed);
                } else {
                    let old = prev.fetch_max(upd.downloaded_bytes, Ordering::Relaxed);
                    if upd.downloaded_bytes > old {
                        qb.record(upd.downloaded_bytes - old);
                    }
                }
                eng.coord.lock().touch_progress(&did, Instant::now());
                let to_persist = {
                    let mut map = eng.downloads.write();
                    if let Some(it) = map.get_mut(&did) {
                        // Allow the active I/O owner to flush its final chunk/byte checkpoint
                        // while draining to pause even after a successor worker was queued behind
                        // its exit barrier.
                        if !eng.is_io_owner(&did, run_id) {
                            return;
                        }
                        it.downloaded_bytes = upd.downloaded_bytes;
                        if upd.total_bytes > 0 {
                            it.total_bytes = upd.total_bytes;
                        }
                        it.chunks = upd.chunks;
                        if eng.is_current_worker(&did, run_id) {
                            it.speed_bps = upd.speed_bps;
                            it.eta_seconds = upd.eta_seconds;
                        }
                        let mut lf = db_flush.lock();
                        if lf.elapsed() >= Duration::from_secs(2) {
                            *lf = Instant::now();
                            Some(it.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(it) = to_persist {
                    eng.persist_download_progress(&it);
                }
            })
        };

        let on_preintercept: Option<PreInterceptVerdict> = if is_captured {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            Some(Arc::new(move |ok: bool, reason: &str| {
                let pending_tx = eng.preintercept_txs.lock().remove(&did);
                if let Some(tx) = pending_tx {
                    let verdict = if ok {
                        CapturePreInterceptVerdict::Claimed
                    } else if is_slot_contention_reason(reason) {
                        CapturePreInterceptVerdict::SlotContention {
                            reason: reason.to_string(),
                        }
                    } else {
                        CapturePreInterceptVerdict::Rejected {
                            reason: reason.to_string(),
                        }
                    };
                    let _ = tx.send(verdict);
                }
            }))
        } else {
            None
        };

        let on_encryption_detected: EncryptionDetectedCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            Arc::new(move |fname: &str| {
                let should_emit = {
                    let mut map = eng.downloads.write();
                    if eng.is_current_worker(&did, run_id)
                        && let Some(it) = map.get_mut(&did)
                    {
                        if !it.password_protected {
                            it.password_protected = true;
                            eng.persist_download(it, false);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                if should_emit {
                    eng.emit(EngineEvent::ArchivePasswordDetected {
                        download_id: did.clone(),
                        filename: fname.to_string(),
                        is_completed: false,
                    });
                    eng.emit_downloads_updated(true);
                }
            })
        };

        let on_refresh_url: Option<RefreshUrlCallback> =
            if !is_captured && is_file_host(&item.url) {
                let eng = Arc::clone(self);
                let orig = item.url.clone();
                let route_clone = route.clone();
                let settings_clone = settings.clone();
                Some(Arc::new(move || {
                    let eng = Arc::clone(&eng);
                    let orig = orig.clone();
                    let route_clone = route_clone.clone();
                    let settings_clone = settings_clone.clone();
                    Box::pin(async move {
                        let ck = eng
                            .load_cookie_header_for_url(&orig, false, &settings_clone)
                            .await;
                        let ctx = eng.build_resolver_context(
                            &settings_clone,
                            &route_clone,
                            ck,
                            false,
                        );
                        if let Ok(Some(items)) = resolve_file_host(&orig, &ctx).await
                            && let Some(ready) = items.into_iter().find(|g| g.status == "ready")
                                && !ready.resolved_url.is_empty() {
                                    return Some((ready.resolved_url, ready.extra_headers));
                                }
                        None
                    })
                }))
            } else {
                None
            };

        // Guard against filename collisions with any OTHER tracked download in the same
        // directory BEFORE inspecting or unlinking `.aetherpart`. If another download owns
        // `(save_dir, filename)`, never unlink its `.aetherpart` — allocate a unique filename
        // avoiding both on-disk files/`.aetherpart` and all other tracked downloads, and persist it.
        // Only run the orphan-preallocated `.aetherpart` unlink when `download_id` is the sole owner.
        let mut saved_chunks = item.chunks.clone();
        let save_dir_path = PathBuf::from(&item.save_dir);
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
        let dir_key = normalized_save_dir_key_cached(&mut dir_cache, &item.save_dir);
        let mut sole_owner = true;
        {
            let mut map = self.downloads.write();
            let cur_name_key = normalized_filename_key(&filename);
            let other_owns_name = map.values().any(|other| {
                other.id != download_id
                    && normalized_save_dir_key_cached(&mut dir_cache, &other.save_dir) == dir_key
                    && normalized_filename_key(&other.filename) == cur_name_key
                    && ((saved_chunks.is_empty() && item.downloaded_bytes == 0)
                        || other.status == DownloadStatus::Downloading
                        || other.downloaded_bytes > 0
                        || !other.chunks.is_empty())
            });
            if other_owns_name {
                sole_owner = false;
                let occupied: HashSet<String> = map
                    .values()
                    .filter(|other| {
                        other.id != download_id
                            && normalized_save_dir_key_cached(&mut dir_cache, &other.save_dir)
                                == dir_key
                    })
                    .map(|other| normalized_filename_key(&other.filename))
                    .collect();
                let unique_name =
                    unique_filename_avoiding_set(&save_dir_path, &filename, &occupied);
                filename = unique_name.clone();
                saved_chunks.clear();
                prev_dl_bytes.store(0, Ordering::Relaxed);
                if self.is_io_owner(download_id, run_id)
                    && let Some(it) = map.get_mut(download_id)
                {
                    it.filename = unique_name;
                    it.chunks.clear();
                    it.downloaded_bytes = 0;
                    self.persist_download(it, false);
                }
            }
        }
        if !sole_owner {
            self.emit_downloads_updated(false);
        }

        // Guard against an orphaned preallocated `.aetherpart` left on disk without saved
        // chunk state (e.g. a multi-chunk worker paused right after `fast_preallocate` before
        // any chunk flushed bytes/progress). Passing a non-empty preallocated file with empty
        // `saved_chunks` into `download_http` would be misinterpreted as a single-stream resume
        // and could promote an all-zero file as Completed!
        if sole_owner && saved_chunks.is_empty() {
            let cand_target = save_dir_path.join(sanitize_filename(&filename));
            let cand_part = part_path(&cand_target);
            if let Ok(meta) = fs::metadata(win_long_fs_path(&cand_part)) {
                let disk_len = meta.len();
                let orphan_preallocated = item.downloaded_bytes == 0
                    || (total_bytes > 0
                        && disk_len >= total_bytes
                        && item.downloaded_bytes < total_bytes);
                if orphan_preallocated {
                    let _ = safe_unlink(&cand_part);
                    prev_dl_bytes.store(0, Ordering::Relaxed);
                    if item.downloaded_bytes > 0 {
                        let mut map = self.downloads.write();
                        if self.is_io_owner(download_id, run_id)
                            && let Some(it) = map.get_mut(download_id)
                        {
                            it.downloaded_bytes = 0;
                            it.chunks.clear();
                            self.persist_download(it, false);
                        }
                    }
                    saved_chunks.clear();
                }
            }
        }

        let redirect_hop_guard: Option<aether_net::RedirectHopGuardCallback> =
            if settings.proxy_mode.eq_ignore_ascii_case("always_proxy") && route.proxy_url.is_none()
            {
                let bypass_debrid = settings.proxy_bypass_debrid;
                Some(Arc::new(move |hop: &str| {
                    if is_loopback_url(hop) || (bypass_debrid && is_debrid_cdn_url(hop)) {
                        Ok(())
                    } else {
                        Err(format!(
                            "Always Use Proxy Pool blocked unproxied redirect hop to {hop}"
                        ))
                    }
                }))
            } else {
                None
            };

        let opts = HttpDownloadOptions {
            download_id: download_id.to_string(),
            url: target_url,
            orig_url: item.url.clone(),
            save_dir: PathBuf::from(&item.save_dir),
            filename,
            extra_headers,
            route: route.clone(),
            host_key: host_key.clone(),
            desired_chunks: settings.chunks_per_download.clamp(1, 32) as usize,
            total_bytes,
            supports_range,
            saved_chunks,
            etag: item.etag.clone(),
            last_modified: item.last_modified.clone(),
            expect_file: true,
            is_debrid,
            premium_multi_chunk: settings.premium_multi_chunk,
            prefer_chrome_tls: true,
            limiter: Arc::clone(&self.limiter),
            pause_token: Arc::clone(pause_token),
            cancel_token: Arc::clone(cancel_token),
            pause_notify: Some(Arc::clone(pause_notify)),
            cancel_notify: Some(Arc::clone(cancel_notify)),
            on_progress: Some(on_progress),
            on_preintercept,
            on_encryption_detected: Some(on_encryption_detected),
            on_refresh_url,
            redirect_hop_guard,
            host_caps: None,
        };

        let outcome = match download_http(opts).await {
            Ok(out) => out,
            Err(err) => {
                // Persist latest chunk state to DB on pause so subsequent resumes have exact offsets
                let to_persist = {
                    let map = self.downloads.read();
                    if self.is_io_owner(download_id, run_id) {
                        map.get(download_id).cloned()
                    } else {
                        None
                    }
                };
                if let Some(it) = to_persist {
                    self.persist_download_progress(&it);
                }
                return Err(err);
            }
        };
        quota_batcher.flush();

        let mut orphaned_final: Option<PathBuf> = None;
        {
            let mut map = self.downloads.write();
            let cancelled = cancel_token.load(Ordering::Acquire);
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if let Some(it) = map.get_mut(download_id)
                && self.can_commit_promoted_metadata_locked(download_id, run_id, cancel_token, it)
            {
                it.filename = outcome.filename.clone();
                it.resolved_url = outcome.final_url.clone();
                it.total_bytes = outcome.total_bytes;
                it.downloaded_bytes = outcome.downloaded_bytes;
                it.supports_range = outcome.supports_range;
                it.etag = outcome.etag.clone();
                it.last_modified = outcome.last_modified.clone();
                it.chunks.clear();
                it.password_protected |= outcome.password_protected;
                self.persist_download(it, false);
            } else if cancelled && !shutting_down && !map.contains_key(download_id) {
                // Item was cancelled & removed in the microsecond window between file promotion
                // and DB recording — unlink the newly promoted file so it is not orphaned on disk.
                orphaned_final = Some(outcome.final_path.clone());
            }
        }
        if let Some(orphan) = orphaned_final {
            let _ = safe_unlink(&orphan);
            return Err(NetError::Cancelled);
        }
        Ok(outcome.final_path)
    }

}
