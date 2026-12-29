// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

impl AetherEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_torrent_download(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        item: &DownloadItem,
        settings: &AppSettings,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> NetResult<Option<PathBuf>> {
        // Fail-closed check for `torrent_require_encryption` BEFORE touching disk or resuming
        // any previously started unencrypted `Native` GID — surfaces the clear actionable error
        // directly on the `DownloadItem` without pointless retries.
        let effective_kind = TorrentEngineKind::resolve_effective_kind(
            &settings.torrent_engine,
            settings.torrent_require_encryption,
        )
        .map_err(NetError::Other)?;

        let save_dir = PathBuf::from(&item.save_dir);
        fs::create_dir_all(win_long_fs_path(&save_dir))
            .map_err(|e| NetError::Other(format!("Failed creating torrent save dir: {e}")))?;

        // Extract raw torrent bytes if present (and normalize torrent-b64:// -> torrent-file://)
        let mut raw_torrent_bytes: Option<Vec<u8>> = None;
        let mut my_infohash: Option<String> = None;

        if let Some(b64) = load_torrent_b64_from_resolved(&item.resolved_url) {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| NetError::Other(format!("Corrupt .torrent base64 metadata: {e}")))?;
            if let Ok(meta) = parse_torrent_bytes(&raw) {
                my_infohash = normalize_infohash_hex(&meta.info_hash);
            }
            if item.resolved_url.starts_with("torrent-b64://")
                && let Ok(tf) = save_torrent_bytes_to_disk(
                    &raw,
                    my_infohash.as_deref().unwrap_or(""),
                    false,
                )
            {
                let mut map = self.downloads.write();
                if self.is_current_worker(download_id, run_id)
                    && let Some(it) = map.get_mut(download_id)
                {
                    it.resolved_url = tf;
                    self.persist_download(it, false);
                }
            }
            raw_torrent_bytes = Some(raw);
        } else if item.resolved_url.starts_with("torrent-file://") {
            return Err(NetError::Other(
                "Cached .torrent metadata file is missing from disk — please re-add the .torrent file."
                    .into(),
            ));
        } else if item.url.trim().to_ascii_lowercase().starts_with("magnet:") {
            let meta = parse_magnet_url(item.url.trim());
            my_infohash = normalize_infohash_hex(&meta.info_hash);
        } else if item
            .resolved_url
            .trim()
            .to_ascii_lowercase()
            .starts_with("magnet:")
        {
            let meta = parse_magnet_url(item.resolved_url.trim());
            my_infohash = normalize_infohash_hex(&meta.info_hash);
        }

        // Atomically reserve infohash BEFORE launching the torrent backend to eliminate
        // TOCTOU duplicate concurrent additions of the same infohash.
        let _infohash_guard: Option<TorrentInfohashGuard> = if let Some(ref ih) = my_infohash {
            let ih_key = ih.to_ascii_lowercase();
            let dup_in_downloads = {
                let map = self.downloads.read();
                map.values().any(|other| {
                    other.id != download_id
                        && other.engine == "torrent"
                        && matches!(
                            other.status,
                            DownloadStatus::Downloading | DownloadStatus::Seeding
                        )
                        && !other.torrent_gid.is_empty()
                        && other.torrent_gid.eq_ignore_ascii_case(&ih_key)
                })
            };
            if dup_in_downloads {
                return Err(NetError::Other(
                    "A torrent with the same infohash is already actively downloading or seeding."
                        .into(),
                ));
            }
            if !self
                .coord
                .lock()
                .reserve_torrent_infohash(ih_key.clone(), download_id)
            {
                return Err(NetError::Other(
                    "A torrent with the same infohash is already actively downloading or seeding."
                        .into(),
                ));
            }
            Some(TorrentInfohashGuard {
                coord: Arc::clone(&self.coord),
                infohash: ih_key,
                download_id: download_id.to_string(),
            })
        } else {
            None
        };

        // Resume existing GID ONLY if still alive AND compatible with `effective_kind`
        // (never resume an unencrypted `Native` GID after `torrent_require_encryption` was enabled).
        // Sync live DHT/PEX BEFORE `poll_stats(&gid)` so if `sync_dht` tore down an idle/paused
        // public session (evicting `gid`), we cleanly fall through to re-add under the new setting
        // instead of trying to resume an evicted GID.
        let already_stopping_pre = cancel_token.load(Ordering::Acquire)
            || pause_token.load(Ordering::Acquire)
            || self.shutting_down.load(Ordering::Acquire);
        if !already_stopping_pre {
            self.torrents
                .sync_dht(settings.torrent_enable_dht)
                .await
                .map_err(NetError::Other)?;
        }

        let mut gid = item.torrent_gid.clone();
        let mut resumed_existing = false;
        if !gid.is_empty() {
            let recorded_kind = self.coord.lock().torrent_gid_engines.get(&gid).copied();
            let engine_compatible = match recorded_kind {
                Some(prev_kind) => prev_kind == effective_kind,
                None => !settings.torrent_require_encryption,
            };
            if !engine_compatible {
                self.coord.lock().torrent_gid_engines.remove(&gid);
                let _ = self.torrents.remove(&gid, false).await;
                gid.clear();
            } else if let Ok(st) = self.torrents.poll_stats(&gid).await {
                if st.state != "removed" {
                    let already_stopping = cancel_token.load(Ordering::Acquire)
                        || pause_token.load(Ordering::Acquire)
                        || self.shutting_down.load(Ordering::Acquire);
                    if !already_stopping {
                        if let Err(err) = self.torrents.resume(&gid).await {
                            debug!(
                                id = %download_id,
                                gid = %gid,
                                "Existing torrent GID could not be resumed ({err}); re-adding cleanly"
                            );
                            self.coord.lock().torrent_gid_engines.remove(&gid);
                            gid.clear();
                        } else {
                            self.torrents
                                .update_limits(
                                    settings.speed_limit_kbps,
                                    settings.torrent_upload_limit_kbps,
                                    Some(settings.torrent_max_peers),
                                    Some(settings.torrent_sequential),
                                )
                                .await;
                            resumed_existing = true;
                        }
                    } else {
                        resumed_existing = true;
                    }
                } else {
                    self.coord.lock().torrent_gid_engines.remove(&gid);
                    gid.clear();
                }
            } else {
                self.coord.lock().torrent_gid_engines.remove(&gid);
                gid.clear();
            }
        }

        if gid.is_empty() {
            let (new_gid, kind) = if let Some(ref raw) = raw_torrent_bytes {
                self.torrents
                    .add_torrent_bytes(raw, &save_dir, settings)
                    .await
                    .map_err(NetError::Other)?
            } else {
                let magnet = if item.url.trim().to_ascii_lowercase().starts_with("magnet:") {
                    item.url.trim()
                } else {
                    item.resolved_url.trim()
                };
                self.torrents
                    .add_magnet(magnet, &save_dir, settings)
                    .await
                    .map_err(NetError::Other)?
            };
            debug!(
                id = %download_id,
                engine = kind.as_str(),
                require_encryption = settings.torrent_require_encryption,
                sequential = settings.torrent_sequential,
                "Started BitTorrent transfer"
            );
            gid = new_gid;
            self.coord.lock().torrent_gid_engines.insert(gid.clone(), kind);
            let mut persisted_gid = false;
            let removed_concurrently = {
                let mut map = self.downloads.write();
                match map.get_mut(download_id) {
                    Some(it) => {
                        let cancelled = cancel_token.load(Ordering::Acquire);
                        let shutting_down = self.shutting_down.load(Ordering::Acquire);
                        if (!cancelled || shutting_down)
                            && (self.is_current_worker(download_id, run_id)
                                || self.is_io_owner(download_id, run_id))
                        {
                            it.torrent_gid = gid.clone();
                            self.persist_download(it, false);
                            persisted_gid = true;
                        }
                        false
                    }
                    None => true,
                }
            };
            if removed_concurrently || !persisted_gid {
                self.coord.lock().torrent_gid_engines.remove(&gid);
                let _ = self.torrents.remove(&gid, false).await;
                let cancelled = cancel_token.load(Ordering::Acquire);
                let shutting_down = self.shutting_down.load(Ordering::Acquire);
                return Err(if shutting_down {
                    NetError::Paused
                } else if removed_concurrently || cancelled {
                    NetError::Cancelled
                } else {
                    NetError::Paused
                });
            }
        }

        let prior_ul_bytes = item.uploaded_bytes;
        let mut prior_seed_secs = item.seeding_elapsed_secs;
        let mut session_ul_baseline: Option<u64> = if resumed_existing { None } else { Some(0) };
        let mut seeding_started_at: Option<Instant> = None;
        let stop_seed_notify = self.coord.lock().stop_seed_notify_for(download_id);
        struct StopSeedNotifyGuard<'a> {
            engine: &'a AetherEngine,
            download_id: &'a str,
            run_id: u64,
            notify: Arc<Notify>,
        }
        impl Drop for StopSeedNotifyGuard<'_> {
            fn drop(&mut self) {
                let mut coord = self.engine.coord.lock();
                if coord.is_current_worker(self.download_id, self.run_id) {
                    coord.set_stop_seed(self.download_id, false);
                }
                coord.clear_stop_seed_notify_if_ptr_eq(self.download_id, &self.notify);
            }
        }
        let _stop_seed_guard = StopSeedNotifyGuard {
            engine: self,
            download_id,
            run_id,
            notify: Arc::clone(&stop_seed_notify),
        };
        let mut was_seeding = false;
        let mut meta_started_at = Instant::now();
        let mut last_persist = Instant::now();
        let mut checked_disk_total = 0u64;
        let mut final_name = item.filename.clone();
        let mut completed_cleanly = false;

        loop {
            let cancelled = cancel_token.load(Ordering::Acquire);
            if self.shutting_down.load(Ordering::Acquire) {
                if self.is_current_worker(download_id, run_id) {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Paused);
            }
            if cancelled {
                // `gid` has already been persisted onto `it.torrent_gid`, so pause here and let
                // `remove_downloads_internal` / `redownload_item` call `self.torrents.remove`
                // with the authoritative `delete_files` flag after awaiting worker exit.
                if self.is_current_worker(download_id, run_id)
                    || self.is_io_owner(download_id, run_id)
                    || !self.downloads.read().contains_key(download_id)
                {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Cancelled);
            }
            if pause_token.load(Ordering::Acquire) || !self.is_current_worker(download_id, run_id) {
                if self.is_current_worker(download_id, run_id) {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Paused);
            }

            let stats = self
                .torrents
                .poll_stats(&gid)
                .await
                .map_err(NetError::Other)?;

            if pause_token.load(Ordering::Acquire)
                || cancel_token.load(Ordering::Acquire)
                || self.shutting_down.load(Ordering::Acquire)
                || !self.is_current_worker(download_id, run_id)
            {
                break;
            }

            if stats.state == "error" {
                if self.is_current_worker(download_id, run_id) {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Other(if stats.error.is_empty() {
                    "BitTorrent engine reported an error".into()
                } else {
                    stats.error
                }));
            }
            if stats.state == "removed" {
                return Err(NetError::Other(
                    "Torrent disappeared from the BitTorrent backend".into(),
                ));
            }

            let now = Instant::now();
            if stats.total_bytes == 0 && stats.peers == 0 && stats.seeders == 0 {
                if now.duration_since(meta_started_at).as_secs_f64()
                    >= TORRENT_ZERO_PEER_METADATA_TIMEOUT_SECS
                {
                    if self.is_current_worker(download_id, run_id) {
                        self.coord.lock().torrent_gid_engines.remove(&gid);
                        let _ = self.torrents.remove(&gid, false).await;
                        let mut map = self.downloads.write();
                        if let Some(it) = map.get_mut(download_id) {
                            it.torrent_gid.clear();
                            self.persist_download(it, false);
                        }
                    }
                    return Err(NetError::Other(
                        "Magnet metadata timed out after 5 minutes with 0 peers — retry when peers are online."
                            .into(),
                    ));
                }
            } else {
                meta_started_at = now;
            }

            if stats.total_bytes > checked_disk_total {
                let net_need = stats.total_bytes.saturating_sub(stats.downloaded_bytes);
                if let Err(e) = ensure_disk_space(&save_dir, net_need, None) {
                    if self.is_current_worker(download_id, run_id) {
                        let _ = self.torrents.pause(&gid).await;
                    }
                    return Err(NetError::InsufficientDiskSpace(e));
                }
                checked_disk_total = stats.total_bytes;
            }

            if !stats.name.trim().is_empty() {
                final_name = sanitize_filename(&stats.name);
            }

            let session_ul = stats.uploaded_bytes;
            let base = match session_ul_baseline {
                Some(b) if session_ul >= b => b,
                _ => {
                    session_ul_baseline = Some(session_ul);
                    session_ul
                }
            };
            let cum_ul_bytes = prior_ul_bytes.saturating_add(session_ul.saturating_sub(base));
            let raw_ratio = if stats.total_bytes > 0 {
                cum_ul_bytes as f64 / stats.total_bytes as f64
            } else {
                0.0
            };

            let seeding_now =
                stats.is_finished || stats.state == "seeding" || stats.state == "complete";
            if seeding_now {
                if seeding_started_at.is_none() {
                    seeding_started_at = Some(now);
                }
            } else if let Some(started) = seeding_started_at.take() {
                prior_seed_secs += now.duration_since(started).as_secs_f64();
            }
            let cum_seed_secs = prior_seed_secs
                + seeding_started_at
                    .map(|s| now.duration_since(s).as_secs_f64())
                    .unwrap_or(0.0);

            let dl_bps = if seeding_now {
                0.0
            } else {
                stats.speed_bps as f64
            };
            let ul_bps = stats.upload_bps as f64;
            let eta = if !seeding_now
                && stats.total_bytes > stats.downloaded_bytes
                && dl_bps > 1.0
            {
                ((stats.total_bytes - stats.downloaded_bytes) as f64 / dl_bps) as u64
            } else {
                0
            };

            self.coord.lock().touch_progress(download_id, now);

            let to_persist = {
                let mut map = self.downloads.write();
                let Some(it) = map.get_mut(download_id) else {
                    break;
                };
                if !self.is_current_worker(download_id, run_id)
                    || pause_token.load(Ordering::Acquire)
                    || cancel_token.load(Ordering::Acquire)
                    || self.shutting_down.load(Ordering::Acquire)
                {
                    break;
                }
                let mut filename_changed = false;
                if !final_name.is_empty() && it.filename != final_name {
                    it.filename = final_name.clone();
                    filename_changed = true;
                }
                if stats.total_bytes > 0 {
                    it.total_bytes = stats.total_bytes;
                }
                it.downloaded_bytes = stats.downloaded_bytes;
                it.speed_bps = dl_bps;
                it.upload_bps = ul_bps;
                it.seeders = stats.seeders;
                it.peers = stats.peers;
                it.uploaded_bytes = cum_ul_bytes;
                it.seeding_elapsed_secs = cum_seed_secs;
                it.share_ratio = (raw_ratio * 100.0).round() / 100.0;
                it.eta_seconds = eta;
                let next_status = if seeding_now {
                    DownloadStatus::Seeding
                } else {
                    DownloadStatus::Downloading
                };
                let status_changed = it.status != next_status;
                it.status = next_status;
                if filename_changed || status_changed {
                    last_persist = now;
                    self.persist_download(it, false);
                    None
                } else if last_persist.elapsed() >= Duration::from_secs(2) {
                    last_persist = now;
                    Some(it.clone())
                } else {
                    None
                }
            };
            if let Some(it) = to_persist {
                self.persist_download_progress(&it);
            }

            if seeding_now {
                if !was_seeding {
                    was_seeding = true;
                    self.emit_downloads_updated(false);
                    // Free download slot immediately for queued downloads on transition to seeding!
                    self.scheduler_notify.notify_one();
                }
                let cur_settings = self.settings.read().clone();
                let target_ratio = cur_settings.torrent_seed_ratio.max(0.0);
                let target_mins = cur_settings.torrent_seed_time_mins;
                // Consume stop-seeding flag strictly inside `seeding_now` so it can never abort
                // an incomplete download or leak across retries.
                let stop_flag = self.coord.lock().take_stop_seed(download_id);
                let seed_done = stop_flag
                    || (target_ratio <= 0.0 && target_mins == 0)
                    || (target_ratio > 0.0 && raw_ratio >= target_ratio)
                    || (target_mins > 0 && cum_seed_secs >= (target_mins as f64) * 60.0)
                    || stats.state == "complete";

                if seed_done {
                    let cancelled = cancel_token.load(Ordering::Acquire);
                    let shutting_down = self.shutting_down.load(Ordering::Acquire);
                    let can_finalize_seed = (!cancelled || shutting_down)
                        && (self.is_current_worker(download_id, run_id)
                            || (self.is_io_owner(download_id, run_id)
                                && self.coord.lock().has_worker(download_id)));
                    if !can_finalize_seed {
                        break;
                    }
                    self.coord.lock().torrent_gid_engines.remove(&gid);
                    let _ = self.torrents.remove(&gid, false).await;
                    {
                        let mut map = self.downloads.write();
                        if let Some(it) = map.get_mut(download_id)
                            && self.can_commit_promoted_metadata_locked(
                                download_id,
                                run_id,
                                cancel_token,
                                it,
                            )
                        {
                            it.torrent_gid.clear();
                            it.uploaded_bytes = cum_ul_bytes;
                            it.seeding_elapsed_secs = cum_seed_secs;
                            self.persist_download(it, false);
                        }
                    }
                    completed_cleanly = true;
                    break;
                }
            } else {
                was_seeding = false;
            }

            tokio::select! {
                _ = stop_seed_notify.notified(), if seeding_now => {}
                _ = wait_or_cancel(
                    tokio::time::sleep(Duration::from_millis(500)),
                    None,
                    pause_token,
                    cancel_token,
                    Some(pause_notify),
                    Some(cancel_notify),
                    None,
                ) => {}
            }
        }

        if !completed_cleanly {
            let cancelled = cancel_token.load(Ordering::Acquire);
            if self.shutting_down.load(Ordering::Acquire) {
                if self.is_current_worker(download_id, run_id) {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Paused);
            }
            if cancelled {
                // `gid` has already been persisted onto `it.torrent_gid`, so pause here and let
                // `remove_downloads_internal` / `redownload_item` call `self.torrents.remove`
                // with the authoritative `delete_files` flag after awaiting worker exit.
                if self.is_current_worker(download_id, run_id)
                    || self.is_io_owner(download_id, run_id)
                    || !self.downloads.read().contains_key(download_id)
                {
                    let _ = self.torrents.pause(&gid).await;
                }
                return Err(NetError::Cancelled);
            }
            if self.is_current_worker(download_id, run_id) {
                let _ = self.torrents.pause(&gid).await;
            }
            return Err(NetError::Paused);
        }

        let candidate = save_dir.join(&final_name);
        if win_long_fs_path(&candidate).exists() {
            Ok(Some(candidate))
        } else {
            Ok(None)
        }
    }

}
