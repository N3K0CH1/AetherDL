// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

impl AetherEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_ytdlp_hop(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        item: &DownloadItem,
        settings: &AppSettings,
        route: &RouteSpec,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> NetResult<PathBuf> {
        let last_db_flush = Arc::new(Mutex::new(Instant::now()));
        let on_progress: ProgressCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            let db_flush = Arc::clone(&last_db_flush);
            Arc::new(move |upd: ProgressUpdate| {
                eng.coord.lock().touch_progress(&did, Instant::now());
                let to_persist = {
                    let mut map = eng.downloads.write();
                    if let Some(it) = map.get_mut(&did) {
                        if !eng.is_io_owner(&did, run_id) {
                            return;
                        }
                        it.downloaded_bytes = upd.downloaded_bytes;
                        if upd.total_bytes > 0 {
                            it.total_bytes = upd.total_bytes;
                        }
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

        let out_path = match download_ytdlp(YtdlpOptions {
            url: item.url.clone(),
            save_dir: PathBuf::from(&item.save_dir),
            filename: item.filename.clone(),
            format_id: item.format_id.clone(),
            ydl_format_spec: item.ydl_format_spec.clone(),
            container: item.container.clone(),
            codec: item.codec.clone(),
            is_live: item.is_live,
            live_from_start: item.live_from_start,
            cookies_browser: settings.cookies_browser.clone(),
            cookies_file: settings.cookies_file.clone(),
            route: route.clone(),
            chunks_per_download: settings.chunks_per_download,
            speed_limit_kbps: settings.speed_limit_kbps,
            known_total_bytes: item.total_bytes,
            pause_token: Arc::clone(pause_token),
            cancel_token: Arc::clone(cancel_token),
            pause_notify: Some(Arc::clone(pause_notify)),
            cancel_notify: Some(Arc::clone(cancel_notify)),
            on_progress: Some(on_progress),
            ytdlp_bin_override: None,
        })
        .await
        {
            Ok(p) => p,
            Err(err) => {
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

        let final_sz = fs::metadata(win_long_fs_path(&out_path))
            .map(|m| m.len())
            .unwrap_or(item.downloaded_bytes);
        let final_name = out_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| item.filename.clone());
        {
            let mut map = self.downloads.write();
            if let Some(it) = map.get_mut(download_id)
                && self.can_commit_promoted_metadata_locked(download_id, run_id, cancel_token, it)
            {
                it.filename = final_name;
                it.total_bytes = final_sz.max(it.total_bytes);
                it.downloaded_bytes = final_sz;
                self.persist_download(it, false);
            }
        }
        Ok(out_path)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_ftp_hop(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        item: &DownloadItem,
        pause_token: &CancelToken,
        cancel_token: &CancelToken,
        pause_notify: &Arc<Notify>,
        cancel_notify: &Arc<Notify>,
    ) -> NetResult<PathBuf> {
        let last_db_flush = Arc::new(Mutex::new(Instant::now()));
        let on_progress: ProgressCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            let db_flush = Arc::clone(&last_db_flush);
            Arc::new(move |upd: ProgressUpdate| {
                eng.coord.lock().touch_progress(&did, Instant::now());
                let to_persist = {
                    let mut map = eng.downloads.write();
                    if let Some(it) = map.get_mut(&did) {
                        if !eng.is_io_owner(&did, run_id) {
                            return;
                        }
                        it.downloaded_bytes = upd.downloaded_bytes;
                        if upd.total_bytes > 0 {
                            it.total_bytes = upd.total_bytes;
                        }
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

        let on_encryption_detected: EncryptionDetectedCallback = {
            let eng = Arc::clone(self);
            let did = download_id.to_string();
            Arc::new(move |fname: &str| {
                let should_emit = {
                    let mut map = eng.downloads.write();
                    if eng.is_current_worker(&did, run_id)
                        && let Some(it) = map.get_mut(&did)
                        && !it.password_protected
                    {
                        it.password_protected = true;
                        eng.persist_download(it, false);
                        true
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
                }
            })
        };

        let outcome = match download_ftp(FtpDownloadOptions {
            url: item.url.clone(),
            save_dir: PathBuf::from(&item.save_dir),
            filename: item.filename.clone(),
            persisted_downloaded_bytes: item.downloaded_bytes,
            limiter: Arc::clone(&self.limiter),
            pause_token: Arc::clone(pause_token),
            cancel_token: Arc::clone(cancel_token),
            pause_notify: Some(Arc::clone(pause_notify)),
            cancel_notify: Some(Arc::clone(cancel_notify)),
            on_progress: Some(on_progress),
            on_encryption_detected: Some(on_encryption_detected),
        })
        .await
        {
            Ok(out) => out,
            Err(err) => {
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

        {
            let mut map = self.downloads.write();
            if let Some(it) = map.get_mut(download_id)
                && self.can_commit_promoted_metadata_locked(download_id, run_id, cancel_token, it)
            {
                it.filename = outcome.filename.clone();
                it.total_bytes = outcome.total_bytes;
                it.downloaded_bytes = outcome.downloaded_bytes;
                it.password_protected |= outcome.password_protected;
                self.persist_download(it, false);
            }
        }
        Ok(outcome.final_path)
    }

}
