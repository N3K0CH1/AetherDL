// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

impl AetherEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_mega_hop(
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
        let quota_batcher = Arc::new(QuotaBatcher::new(
            "mega".into(),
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
                    eng.emit_downloads_updated(true);
                }
            })
        };

        let outcome = match stream_mega_file(MegaDownloadOptions {
            download_id: download_id.to_string(),
            url: item.url.clone(),
            resolved_url: item.resolved_url.clone(),
            save_dir: PathBuf::from(&item.save_dir),
            filename: item.filename.clone(),
            expected_size: item.total_bytes,
            max_chunks: settings.chunks_per_download.clamp(1, 6) as usize,
            route: route.clone(),
            limiter: Arc::clone(&self.limiter),
            pause_token: Arc::clone(pause_token),
            cancel_token: Arc::clone(cancel_token),
            pause_notify: Some(Arc::clone(pause_notify)),
            cancel_notify: Some(Arc::clone(cancel_notify)),
            on_progress: Some(on_progress),
            on_metadata: Some(self.build_metadata_callback(download_id, run_id)),
            on_encryption_detected: Some(on_encryption_detected),
            api_url_override: None,
            persisted_downloaded_bytes: Some(item.downloaded_bytes),
        })
        .await
        {
            Ok(out) => out,
            Err(err) => {
                quota_batcher.flush();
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

        self.commit_or_unlink_promoted_file(
            download_id,
            run_id,
            cancel_token,
            &outcome.final_path,
            |it| {
                it.filename = outcome.filename.clone();
                it.total_bytes = outcome.total_bytes;
                it.downloaded_bytes = outcome.downloaded_bytes;
                it.chunks.clear();
                it.password_protected |= outcome.password_protected;
            },
        )?;
        Ok(outcome.final_path)
    }

}
