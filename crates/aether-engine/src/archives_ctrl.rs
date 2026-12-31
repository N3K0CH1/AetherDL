// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Post-download archive auto-extraction, multi-part concurrent finish barrier,
//! password learning & priority lookup, and manual re-extraction via `set_archive_password`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use aether_core::fs_io::{part_path, win_long_fs_path};
use aether_core::models::{DownloadStatus, unix_now_f64};
use aether_core::security::sanitize_filename;
use aether_net::archives::{
    ArchiveError, ExtractOptions, SplitArchiveKind, detect_archive_file_encryption,
    extract_archive, find_multipart_group, is_extractable_archive_name, split_archive_info,
};
use aether_net::{CancelToken, NetError, NetResult};
use tokio::sync::Notify;
use tracing::warn;

use crate::ArchivePasswordOutcome;
use crate::coordinator::CoordinatorState;
use crate::manager::{ActiveTaskGuard, AetherEngine, safe_delete_contained_path};

const MAX_MID_EXTRACT_PW_RETRIES: usize = 3;

pub(crate) struct ExtractingSetGuard {
    coord: Arc<parking_lot::Mutex<CoordinatorState>>,
    key: String,
}

impl ExtractingSetGuard {
    pub(crate) fn new(coord: Arc<parking_lot::Mutex<CoordinatorState>>, key: String) -> Self {
        Self { coord, key }
    }

    pub(crate) fn empty(coord: Arc<parking_lot::Mutex<CoordinatorState>>) -> Self {
        Self {
            coord,
            key: String::new(),
        }
    }

    pub(crate) fn key(&self) -> &str {
        &self.key
    }

    /// Explicitly remove the claimed key from `extracting_sets` (idempotent; `Drop` becomes a no-op).
    pub(crate) fn release(&mut self) {
        if !self.key.is_empty() {
            self.coord.lock().extracting_sets.remove(&self.key);
            self.key.clear();
        }
    }
}

impl Drop for ExtractingSetGuard {
    fn drop(&mut self) {
        self.release();
    }
}

pub(crate) struct ExtractOutcome {
    pub warning: String,
    pub extracted_dir: String,
    pub password_prompt_filename: Option<String>,
    pub set_guard: ExtractingSetGuard,
    pub(crate) remaining_targets: Vec<PathBuf>,
    pub(crate) succeeded_targets: Vec<(PathBuf, PathBuf)>,
    pub(crate) split_base_for_siblings: Option<(PathBuf, String)>,
    pub(crate) tried_passwords: HashSet<String>,
    pub(crate) password_retries: usize,
    pub(crate) password_failed: bool,
    pub(crate) skipped_for_shutdown: bool,
    pub(crate) skipped_disabled: bool,
}

impl ExtractOutcome {
    pub(crate) fn empty(coord: Arc<parking_lot::Mutex<CoordinatorState>>) -> Self {
        Self {
            warning: String::new(),
            extracted_dir: String::new(),
            password_prompt_filename: None,
            set_guard: ExtractingSetGuard::empty(coord),
            remaining_targets: Vec::new(),
            succeeded_targets: Vec::new(),
            split_base_for_siblings: None,
            tried_passwords: HashSet::new(),
            password_retries: 0,
            password_failed: false,
            skipped_for_shutdown: false,
            skipped_disabled: false,
        }
    }

    /// Release `set_guard` and evict already-tried transient `set_passwords`.
    /// Callers transitioning item status to `Completed` should call this while holding
    /// `engine.downloads.write()` so release and status transition are atomic.
    pub(crate) fn release_locked(&mut self, engine: &AetherEngine) {
        let key = self.set_guard.key().to_string();
        self.set_guard.release();
        if !key.is_empty() {
            let tried = if self.password_failed {
                Some(&self.tried_passwords)
            } else {
                None
            };
            engine.evict_tried_set_password(&key, tried);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManualFinalizeOutcome {
    Finalized,
    Skipped,
    RetryWithNewPassword,
}

pub(crate) fn canonical_dir_string(dir: &Path) -> String {
    fs::canonicalize(win_long_fs_path(dir))
        .unwrap_or_else(|_| dir.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn canonical_dir_string_cached(
    cache: &mut HashMap<String, String>,
    raw_dir: &str,
) -> String {
    if let Some(hit) = cache.get(raw_dir) {
        return hit.clone();
    }
    let canon = canonical_dir_string(Path::new(raw_dir));
    cache.insert(raw_dir.to_string(), canon.clone());
    canon
}

fn list_dir_entry_names(dir: &Path) -> Vec<String> {
    fs::read_dir(win_long_fs_path(dir))
        .ok()
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// Determine whether `filename` belongs to a split/multi-part archive set in `parent_dir`,
/// returning `Some((base_key, volume_number))` when split, or `None` for single-file archives.
pub(crate) fn split_set_info_for_name(
    filename: &str,
    parent_dir: &Path,
    sibling_names_in_queue: &HashSet<String>,
) -> Option<(String, u32)> {
    split_set_info_for_name_with_entries(filename, parent_dir, sibling_names_in_queue, None)
}

fn split_set_info_for_name_with_entries(
    filename: &str,
    parent_dir: &Path,
    sibling_names_in_queue: &HashSet<String>,
    pre_scanned_entries: Option<&[String]>,
) -> Option<(String, u32)> {
    if let Some(info) = split_archive_info(filename) {
        return Some((info.base_key, info.volume_number));
    }
    let low = filename.to_ascii_lowercase();
    // Base `.rar` with `.r00` siblings, or base `.zip` with `.z01` siblings
    if low.ends_with(".rar") && filename.len() > 4 {
        let stem = filename[..filename.len() - 4].to_ascii_lowercase();
        let has_queue_sib = sibling_names_in_queue.iter().any(|s| {
            split_archive_info(s)
                .map(|i| i.kind == SplitArchiveKind::OldRar && i.base_key == stem)
                .unwrap_or(false)
        });
        if has_queue_sib {
            return Some((stem, 1));
        }
        let has_disk_sib = match pre_scanned_entries {
            Some(entries) => entries.iter().any(|en| {
                let en_clean = en.strip_suffix(".aetherpart").unwrap_or(en);
                split_archive_info(en_clean)
                    .map(|i| i.kind == SplitArchiveKind::OldRar && i.base_key == stem)
                    .unwrap_or(false)
            }),
            None => fs::read_dir(win_long_fs_path(parent_dir))
                .ok()
                .map(|rd| {
                    rd.flatten().any(|e| {
                        let en = e.file_name().to_string_lossy().into_owned();
                        let en_clean = en.strip_suffix(".aetherpart").unwrap_or(&en);
                        split_archive_info(en_clean)
                            .map(|i| i.kind == SplitArchiveKind::OldRar && i.base_key == stem)
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false),
        };
        if has_disk_sib {
            return Some((stem, 1));
        }
    }
    if low.ends_with(".zip") && filename.len() > 4 {
        let stem = filename[..filename.len() - 4].to_ascii_lowercase();
        let has_queue_sib = sibling_names_in_queue.iter().any(|s| {
            split_archive_info(s)
                .map(|i| i.kind == SplitArchiveKind::WinZip && i.base_key == stem)
                .unwrap_or(false)
        });
        if has_queue_sib {
            return Some((stem, 1));
        }
        let has_disk_sib = match pre_scanned_entries {
            Some(entries) => entries.iter().any(|en| {
                let en_clean = en.strip_suffix(".aetherpart").unwrap_or(en);
                split_archive_info(en_clean)
                    .map(|i| i.kind == SplitArchiveKind::WinZip && i.base_key == stem)
                    .unwrap_or(false)
            }),
            None => fs::read_dir(win_long_fs_path(parent_dir))
                .ok()
                .map(|rd| {
                    rd.flatten().any(|e| {
                        let en = e.file_name().to_string_lossy().into_owned();
                        let en_clean = en.strip_suffix(".aetherpart").unwrap_or(&en);
                        split_archive_info(en_clean)
                            .map(|i| i.kind == SplitArchiveKind::WinZip && i.base_key == stem)
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false),
        };
        if has_disk_sib {
            return Some((stem, 1));
        }
    }
    None
}

fn find_top_level_archives_in_dir(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(win_long_fs_path(dir)) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            fs::symlink_metadata(win_long_fs_path(p))
                .map(|m| !m.file_type().is_symlink() && m.is_file())
                .unwrap_or(false)
        })
        .collect();
    files.sort();

    let mut targets = Vec::new();
    let mut seen_sets = HashSet::new();
    for f in files {
        let Some(name) = f.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        if !is_extractable_archive_name(&name) {
            continue;
        }
        if let Some(info) = split_archive_info(&name) {
            if info.volume_number == 1 && seen_sets.insert(info.base_key) {
                targets.push(f);
            }
        } else {
            targets.push(f);
        }
    }
    targets
}

pub(crate) enum PostExtractDecision {
    /// Item finalized as `Completed` cleanly; caller should emit UI updates & notifications.
    Completed(String),
    /// `auto_extract` was enabled while `status == Downloading` after `maybe_extract_completed`
    /// observed `want_extract == false`; caller should re-run `maybe_extract_completed` once.
    RunExtract,
    /// Late untried archive password arrived while `set_guard` was held; caller should retry.
    RetryPassword,
    /// Graceful shutdown finalized state in memory & SQLite (without UI notifications),
    /// or item was removed / worker was superseded.
    DoneSilent,
    /// Non-shutdown cancellation (`cancel_token == true && !shutting_down`).
    Cancelled,
}

/// Returns `true` if `path` is a non-symlink extractable archive file, or a non-symlink
/// directory containing at least one top-level extractable archive.
pub(crate) fn path_has_extractable_archive(path: &Path) -> bool {
    let fp_long = win_long_fs_path(path);
    let Ok(meta) = fs::symlink_metadata(&fp_long) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    if meta.is_file() {
        let fname = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        is_extractable_archive_name(&fname)
    } else if meta.is_dir() {
        !find_top_level_archives_in_dir(path).is_empty()
    } else {
        false
    }
}

impl AetherEngine {
    /// Commit a finished transfer cleanly when `AetherEngine::shutdown()` fires right after the
    /// download phase completes (before `maybe_extract_completed` runs).
    pub(crate) fn finalize_transfer_complete_on_shutdown(
        &self,
        download_id: &str,
        run_id: u64,
        final_path: Option<&Path>,
    ) {
        if !self.is_current_worker(download_id, run_id) {
            return;
        }
        let want_extract = self
            .downloads
            .read()
            .get(download_id)
            .map(|it| it.auto_extract)
            .unwrap_or(false);
        let has_extractable = want_extract
            && final_path
                .map(path_has_extractable_archive)
                .unwrap_or(false);

        let completed_record_bytes = {
            let mut map = self.downloads.write();
            if !self.is_current_worker(download_id, run_id) {
                return;
            }
            let Some(it) = map.get_mut(download_id) else {
                return;
            };
            let was_never_completed = it.completed_at.is_none();
            it.strip_sensitive_headers();
            it.speed_bps = 0.0;
            it.upload_bps = 0.0;
            it.eta_seconds = 0;
            it.sha256.clear();
            it.error.clear();
            let record_bytes = if it.auto_extract && has_extractable {
                it.status = DownloadStatus::Extracting;
                None
            } else {
                it.status = DownloadStatus::Completed;
                it.completed_at = Some(unix_now_f64());
                was_never_completed.then(|| it.total_bytes.max(it.downloaded_bytes))
            };
            self.persist_download(it, false);
            record_bytes
        };
        if let Some(bytes) = completed_record_bytes {
            self.record_completed_transfer_stats(bytes);
        }
    }

    /// Atomically finalize post-extraction state in memory & SQLite with `set_guard.release()`,
    /// distinguishing graceful `shutdown()` (which sets both `shutting_down` and `cancel_token`)
    /// from user cancellation so completed files, `extracted_dir`, and stripped headers are never
    /// lost or demoted to `Paused`.
    pub(crate) fn finalize_post_extract_step(
        &self,
        download_id: &str,
        run_id: u64,
        cancel_token: &CancelToken,
        extract_outcome: &mut ExtractOutcome,
    ) -> PostExtractDecision {
        // Load `cancel_token` BEFORE `shutting_down` so `shutdown()`'s
        // `shutting_down=true -> cancel_token=true` ordering never misclassifies shutdown as cancel.
        let cancelled_pre = cancel_token.load(Ordering::Acquire);
        let shutting_down_pre = self.shutting_down.load(Ordering::Acquire);
        if cancelled_pre && !shutting_down_pre {
            extract_outcome.release_locked(self);
            return PostExtractDecision::Cancelled;
        }

        // Snapshot saved archive passwords BEFORE acquiring `downloads.write()` so we strictly
        // preserve global lock ordering (`settings` never acquired inside `downloads`).
        let saved_passwords = self.settings.read().archive_passwords.clone();
        let (decision, completed_record_bytes) = {
            let mut map = self.downloads.write();
            let cancelled = cancel_token.load(Ordering::Acquire);
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if cancelled && !shutting_down {
                extract_outcome.release_locked(self);
                return PostExtractDecision::Cancelled;
            }
            let Some(it) = map.get_mut(download_id) else {
                extract_outcome.release_locked(self);
                return PostExtractDecision::DoneSilent;
            };
            if !self.is_current_worker(download_id, run_id) {
                extract_outcome.release_locked(self);
                return PostExtractDecision::DoneSilent;
            }
            if shutting_down {
                extract_outcome.release_locked(self);
                let was_never_completed = it.completed_at.is_none();
                it.strip_sensitive_headers();
                it.speed_bps = 0.0;
                it.upload_bps = 0.0;
                it.eta_seconds = 0;
                it.sha256.clear();
                let record_bytes = if extract_outcome.skipped_for_shutdown
                    || (extract_outcome.skipped_disabled && it.auto_extract)
                {
                    it.status = DownloadStatus::Extracting;
                    it.error.clear();
                    None
                } else {
                    it.status = DownloadStatus::Completed;
                    it.completed_at = Some(unix_now_f64());
                    if !extract_outcome.extracted_dir.is_empty() {
                        it.extracted_dir = extract_outcome.extracted_dir.clone();
                    }
                    if !extract_outcome.warning.is_empty() {
                        it.error = extract_outcome.warning.clone();
                    } else {
                        it.error.clear();
                    }
                    was_never_completed.then(|| it.total_bytes.max(it.downloaded_bytes))
                };
                self.persist_download(it, false);
                (PostExtractDecision::DoneSilent, record_bytes)
            } else if extract_outcome.skipped_disabled && it.auto_extract {
                extract_outcome.release_locked(self);
                (PostExtractDecision::RunExtract, None)
            } else if self.has_untried_auto_extract_password_locked(
                download_id,
                extract_outcome,
                &saved_passwords,
            ) {
                (PostExtractDecision::RetryPassword, None)
            } else {
                extract_outcome.release_locked(self);
                let was_never_completed = it.completed_at.is_none();
                it.status = DownloadStatus::Completed;
                it.speed_bps = 0.0;
                it.upload_bps = 0.0;
                it.eta_seconds = 0;
                it.completed_at = Some(unix_now_f64());
                it.sha256.clear();
                it.strip_sensitive_headers();
                if !extract_outcome.extracted_dir.is_empty() {
                    it.extracted_dir = extract_outcome.extracted_dir.clone();
                }
                if !extract_outcome.warning.is_empty() {
                    it.error = extract_outcome.warning.clone();
                } else {
                    it.error.clear();
                }
                let record_bytes =
                    was_never_completed.then(|| it.total_bytes.max(it.downloaded_bytes));
                self.persist_download(it, false);
                (
                    PostExtractDecision::Completed(it.filename.clone()),
                    record_bytes,
                )
            }
        };
        if let Some(bytes) = completed_record_bytes {
            self.record_completed_transfer_stats(bytes);
        }
        decision
    }

    /// Gather deduplicated password candidates in priority order using a pre-snapshotted
    /// `saved_passwords` slice (safe to call while holding `self.downloads.write()`).
    pub(crate) fn candidate_passwords_with_saved(
        &self,
        download_id: &str,
        set_key: Option<&str>,
        saved_passwords: &[String],
    ) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();

        {
            let coord = self.coord.lock();
            if let Some(pw) = coord.item_password(download_id)
                && !pw.is_empty()
                && seen.insert(pw.clone())
            {
                out.push(pw);
            }
            if let Some(sk) = set_key
                && let Some(pw) = coord.set_passwords.get(sk).cloned()
                && !pw.is_empty()
                && seen.insert(pw.clone())
            {
                out.push(pw);
            }
        }
        for pw in saved_passwords {
            if !pw.is_empty() && seen.insert(pw.clone()) {
                out.push(pw.clone());
            }
        }
        out
    }

    /// Gather deduplicated password candidates in priority order:
    /// 1) Per-item password, 2) Per-split-set password, 3) Saved `settings.archive_passwords`.
    pub(crate) fn candidate_passwords_for(
        &self,
        download_id: &str,
        set_key: Option<&str>,
    ) -> Vec<String> {
        let saved = self.settings.read().archive_passwords.clone();
        self.candidate_passwords_with_saved(download_id, set_key, &saved)
    }

    /// Safely delete verified extracted source archive file(s) — including ALL sibling volumes
    /// of a multi-part set — strictly contained inside `save_dir` when
    /// `settings.delete_archive_after_extract == true`.
    /// Never dereferences symlinks and never deletes anything unless `extracted_dir` exists.
    pub(crate) fn delete_extracted_source_archives(
        &self,
        save_dir: &Path,
        succeeded_targets: &[(PathBuf, PathBuf)],
    ) {
        if succeeded_targets.is_empty() || !self.settings.read().delete_archive_after_extract {
            return;
        }
        let Ok(canon_root) = fs::canonicalize(win_long_fs_path(save_dir)) else {
            return;
        };
        let mut to_delete: Vec<PathBuf> = Vec::new();
        let mut seen: HashSet<PathBuf> = HashSet::new();
        let vol_num_of = |p: &Path| -> u32 {
            let vn = p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            split_archive_info(&vn)
                .map(|info| info.volume_number)
                .unwrap_or(1)
        };
        for (src, ext_dir) in succeeded_targets {
            if ext_dir.as_os_str().is_empty() || !win_long_fs_path(ext_dir).exists() {
                continue;
            }
            let src_name = src
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let src_is_explicit_split = split_archive_info(&src_name).is_some();
            let group = find_multipart_group(src);
            let has_continuation = group.iter().any(|p| vol_num_of(p) > 1);
            let candidates = if src_is_explicit_split || has_continuation {
                let src_vol = vol_num_of(src);
                let mut kept = Vec::new();
                let mut saw_vol1 = false;
                for vol in group {
                    if vol_num_of(&vol) == 1 {
                        if src_vol == 1 {
                            if vol.file_name() != src.file_name() {
                                continue;
                            }
                        } else if saw_vol1 {
                            continue;
                        }
                        saw_vol1 = true;
                    }
                    kept.push(vol);
                }
                if kept.is_empty() {
                    vec![src.clone()]
                } else {
                    kept
                }
            } else {
                vec![src.clone()]
            };
            for vol in candidates {
                if vol == *ext_dir {
                    continue;
                }
                if seen.insert(vol.clone()) {
                    to_delete.push(vol);
                }
            }
        }
        for vol in to_delete {
            safe_delete_contained_path(&vol, &canon_root, false);
        }
    }

    /// Find volume 1 of a multi-part archive ONLY when ALL sibling volumes in the same
    /// directory/set have finished downloading (both in queue state and on disk).
    #[allow(dead_code)]
    pub(crate) fn find_ready_multipart_volume1_locked(
        &self,
        completed_path: &Path,
        base_key: &str,
        exclude_download_id: &str,
        downloads: &std::collections::HashMap<String, aether_core::models::DownloadItem>,
        coord: &CoordinatorState,
    ) -> Option<PathBuf> {
        let mut dir_cache = HashMap::new();
        self.find_ready_multipart_volume1_locked_cached(
            completed_path,
            base_key,
            exclude_download_id,
            downloads,
            coord,
            &mut dir_cache,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn find_ready_multipart_volume1_locked_cached(
        &self,
        completed_path: &Path,
        base_key: &str,
        exclude_download_id: &str,
        downloads: &std::collections::HashMap<String, aether_core::models::DownloadItem>,
        coord: &CoordinatorState,
        dir_cache: &mut HashMap<String, String>,
        pre_scanned_entries: Option<&[String]>,
        pre_multipart_group: Option<&[PathBuf]>,
    ) -> Option<PathBuf> {
        let parent = completed_path.parent()?;
        let parent_key = parent.to_string_lossy().into_owned();
        let parent_canon = canonical_dir_string_cached(dir_cache, &parent_key);
        let sibling_names: HashSet<String> = downloads
            .values()
            .filter(|d| canonical_dir_string_cached(dir_cache, &d.save_dir) == parent_canon)
            .map(|d| d.filename.clone())
            .collect();

        // 1. Verify EVERY queued/tracked sibling volume belonging to this split set is finished!
        for other in downloads.values() {
            if other.id == exclude_download_id {
                continue;
            }
            if canonical_dir_string_cached(dir_cache, &other.save_dir) != parent_canon {
                continue;
            }
            if let Some((other_base, _)) = split_set_info_for_name_with_entries(
                &other.filename,
                parent,
                &sibling_names,
                pre_scanned_entries,
            ) && other_base == base_key
            {
                let is_ready = other.status == DownloadStatus::Completed
                    || coord.is_downloaded_ready(&other.id);
                if !is_ready {
                    return None;
                }
                let other_part = part_path(&parent.join(sanitize_filename(&other.filename)));
                if win_long_fs_path(&other_part).exists() {
                    return None;
                }
            }
        }

        // 2. Also ensure no active `.aetherpart` file matching this split set exists on disk
        let disk_entries_owned;
        let disk_entries: &[String] = match pre_scanned_entries {
            Some(entries) => entries,
            None => {
                disk_entries_owned = list_dir_entry_names(parent);
                &disk_entries_owned
            }
        };
        for en in disk_entries {
            if let Some(stripped) = en.strip_suffix(".aetherpart")
                && let Some((b, _)) = split_set_info_for_name_with_entries(
                    stripped,
                    parent,
                    &sibling_names,
                    Some(disk_entries),
                )
                && b == base_key
                && win_long_fs_path(&parent.join(en)).exists()
            {
                return None;
            }
        }

        // 3. Locate volume 1 on disk
        let group_owned;
        let group: &[PathBuf] = match pre_multipart_group {
            Some(g) => g,
            None => {
                group_owned = find_multipart_group(completed_path);
                &group_owned
            }
        };
        for vol in group {
            let vname = vol
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if let Some(info) = split_archive_info(&vname) {
                if info.volume_number == 1 {
                    return Some(vol.clone());
                }
            } else {
                // Base `.rar` / `.zip` is volume 1 for old-style `.r00` / `.z01` sets
                let low = vname.to_ascii_lowercase();
                if low.ends_with(".rar") || low.ends_with(".zip") {
                    return Some(vol.clone());
                }
            }
        }
        None
    }

    fn clear_sibling_archive_flags(
        &self,
        parent_dir: &Path,
        base_key: &str,
        exclude_id: &str,
        extracted_dir: &str,
    ) {
        // Pre-canonicalize distinct directories and scan `parent_dir` OUTSIDE `downloads.write()`.
        let parent_canon = canonical_dir_string(parent_dir);
        let parent_entries = list_dir_entry_names(parent_dir);
        let distinct_dirs: HashSet<String> = {
            let map = self.downloads.read();
            map.values().map(|d| d.save_dir.clone()).collect()
        };
        let mut dir_cache: HashMap<String, String> = HashMap::with_capacity(distinct_dirs.len());
        for sd in distinct_dirs {
            dir_cache.insert(sd.clone(), canonical_dir_string(Path::new(&sd)));
        }

        let mut map = self.downloads.write();
        let sib_names: HashSet<String> = map
            .values()
            .filter(|d| canonical_dir_string_cached(&mut dir_cache, &d.save_dir) == parent_canon)
            .map(|d| d.filename.clone())
            .collect();
        for item in map.values_mut() {
            if item.id == exclude_id {
                continue;
            }
            if canonical_dir_string_cached(&mut dir_cache, &item.save_dir) != parent_canon {
                continue;
            }
            if let Some((bk, _)) = split_set_info_for_name_with_entries(
                &item.filename,
                parent_dir,
                &sib_names,
                Some(&parent_entries),
            ) && bk == base_key
            {
                if !extracted_dir.is_empty() {
                    item.extracted_dir = extracted_dir.to_string();
                }
                if item
                    .error
                    .starts_with("Download saved, but extraction failed")
                {
                    item.error.clear();
                }
                self.persist_download(item, false);
            }
        }
    }

    /// Remove `set_key` from `self.set_passwords` only when its stored password was already
    /// tried (or unconditionally when `tried` is `None`, e.g. extraction succeeded).
    pub(crate) fn evict_tried_set_password(&self, set_key: &str, tried: Option<&HashSet<String>>) {
        if set_key.is_empty() {
            return;
        }
        let mut coord = self.coord.lock();
        let sp = &mut coord.set_passwords;
        let should_remove = match tried {
            None => true,
            Some(tried_set) => sp
                .get(set_key)
                .map(|pw| tried_set.contains(pw))
                .unwrap_or(false),
        };
        if should_remove {
            sp.remove(set_key);
        }
    }

    /// Check (while caller holds `self.downloads.write()`) whether a new untried password was
    /// submitted while `outcome.set_guard` remained held after a password error.
    pub(crate) fn has_untried_auto_extract_password_locked(
        &self,
        download_id: &str,
        outcome: &ExtractOutcome,
        saved_passwords: &[String],
    ) -> bool {
        if self.shutting_down.load(Ordering::Acquire)
            || !outcome.password_failed
            || outcome.remaining_targets.is_empty()
            || outcome.password_retries >= MAX_MID_EXTRACT_PW_RETRIES
        {
            return false;
        }
        let set_k_opt = if outcome.set_guard.key().is_empty() {
            None
        } else {
            Some(outcome.set_guard.key())
        };
        let retry_pwds =
            self.candidate_passwords_with_saved(download_id, set_k_opt, saved_passwords);
        retry_pwds
            .iter()
            .any(|p| !outcome.tried_passwords.contains(p))
    }

    /// Retry remaining auto-extraction targets after a late `set_archive_password` submission
    /// arrived while `outcome.set_guard` was still held.
    pub(crate) async fn retry_auto_extract_remaining(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        outcome: &mut ExtractOutcome,
        cancel_token: &CancelToken,
    ) -> NetResult<()> {
        outcome.password_retries += 1;
        self.run_auto_extract_targets(download_id, run_id, outcome, cancel_token)
            .await
    }

    /// Post-download automatic archive extraction with atomic multi-part finish barrier.
    ///
    /// Returns `Ok(ExtractOutcome)` with `set_guard` STILL HELD and `password_prompt_filename`
    /// deferred so the caller (`worker.rs` / `capture_bridge.rs`) can release `set_guard`
    /// atomically inside its `downloads.write()` `Completed` transition and emit
    /// `ArchivePasswordDetected { is_completed: true }` only AFTER releasing the lock.
    pub(crate) async fn maybe_extract_completed(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        final_path: &Path,
        cancel_token: &CancelToken,
    ) -> NetResult<ExtractOutcome> {
        // Pre-canonicalize distinct save_dir paths & pre-inspect `final_path` OUTSIDE locks
        // so neither `downloads.read()` nor `extracting_sets.lock()` ever runs O(N) canonicalize
        // or repeated directory scans.
        let mut dir_cache: HashMap<String, String> = {
            let distinct: HashSet<String> = {
                let downloads = self.downloads.read();
                downloads.values().map(|d| d.save_dir.clone()).collect()
            };
            let mut cache = HashMap::with_capacity(distinct.len() + 2);
            for sd in distinct {
                cache.insert(sd.clone(), canonical_dir_string(Path::new(&sd)));
            }
            cache
        };
        let parent_dir = final_path.parent().unwrap_or_else(|| Path::new("."));
        let parent_key = parent_dir.to_string_lossy().into_owned();
        let parent_canon = canonical_dir_string_cached(&mut dir_cache, &parent_key);
        let parent_entries = list_dir_entry_names(parent_dir);

        let fp_long = win_long_fs_path(final_path);
        let meta = fs::symlink_metadata(&fp_long).ok();
        let is_file = meta
            .as_ref()
            .map(|m| !m.file_type().is_symlink() && m.is_file())
            .unwrap_or(false);
        let is_dir = meta
            .as_ref()
            .map(|m| !m.file_type().is_symlink() && m.is_dir())
            .unwrap_or(false);
        let fname = final_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let single_file_set_k = if is_file && is_extractable_archive_name(&fname) {
            fs::canonicalize(&fp_long)
                .unwrap_or_else(|_| final_path.to_path_buf())
                .to_string_lossy()
                .into_owned()
        } else {
            String::new()
        };
        let pre_multipart_group = if is_file && is_extractable_archive_name(&fname) {
            find_multipart_group(final_path)
        } else {
            Vec::new()
        };
        let pre_dir_targets = if is_dir {
            find_top_level_archives_in_dir(final_path)
        } else {
            Vec::new()
        };
        let pre_dir_set_k = if is_dir {
            format!("dir::{}", canonical_dir_string(final_path))
        } else {
            String::new()
        };

        let mut extract_targets: Vec<PathBuf> = Vec::new();
        let mut claimed_set_key = String::new();
        let mut split_base_for_siblings: Option<(PathBuf, String)> = None;
        let mut check_enc_only: Option<PathBuf> = None;
        let mut skipped_for_shutdown = false;
        let mut skipped_disabled = false;

        // Atomic critical section: mark `download_id` ready + check multi-part siblings + claim `extracting_sets`!
        {
            let downloads = self.downloads.read();
            let mut coord = self.coord.lock();
            coord.set_downloaded_ready(download_id, true);

            let item = downloads.get(download_id);
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            let want_extract = item.map(|i| i.auto_extract).unwrap_or(false);
            let do_extract = want_extract && !shutting_down;

            if let Some(it) = item {
                let save_canon = canonical_dir_string_cached(&mut dir_cache, &it.save_dir);
                let sibling_names: HashSet<String> = downloads
                    .values()
                    .filter(|d| {
                        canonical_dir_string_cached(&mut dir_cache, &d.save_dir) == save_canon
                    })
                    .map(|d| d.filename.clone())
                    .collect();

                if do_extract && is_file && is_extractable_archive_name(&fname) {
                    if let Some((base_key, _vol)) = split_set_info_for_name_with_entries(
                        &fname,
                        parent_dir,
                        &sibling_names,
                        Some(&parent_entries),
                    ) {
                        let set_k = format!("{parent_canon}::{base_key}");
                        if !coord.extracting_sets.contains(&set_k)
                            && let Some(vol1) = self.find_ready_multipart_volume1_locked_cached(
                                final_path,
                                &base_key,
                                download_id,
                                &downloads,
                                &coord,
                                &mut dir_cache,
                                Some(&parent_entries),
                                Some(&pre_multipart_group),
                            )
                        {
                            coord.extracting_sets.insert(set_k.clone());
                            claimed_set_key = set_k;
                            split_base_for_siblings = Some((parent_dir.to_path_buf(), base_key));
                            extract_targets.push(vol1);
                        }
                    } else if coord.extracting_sets.insert(single_file_set_k.clone()) {
                        claimed_set_key = single_file_set_k;
                        extract_targets.push(final_path.to_path_buf());
                    }
                } else if do_extract && is_dir {
                    if !pre_dir_targets.is_empty()
                        && coord.extracting_sets.insert(pre_dir_set_k.clone())
                    {
                        claimed_set_key = pre_dir_set_k;
                        extract_targets = pre_dir_targets;
                    }
                } else if shutting_down && want_extract {
                    if is_file && is_extractable_archive_name(&fname) {
                        if let Some((base_key, _vol)) = split_set_info_for_name_with_entries(
                            &fname,
                            parent_dir,
                            &sibling_names,
                            Some(&parent_entries),
                        ) {
                            if self
                                .find_ready_multipart_volume1_locked_cached(
                                    final_path,
                                    &base_key,
                                    download_id,
                                    &downloads,
                                    &coord,
                                    &mut dir_cache,
                                    Some(&parent_entries),
                                    Some(&pre_multipart_group),
                                )
                                .is_some()
                            {
                                skipped_for_shutdown = true;
                            }
                        } else {
                            skipped_for_shutdown = true;
                        }
                    } else if is_dir && !pre_dir_targets.is_empty() {
                        skipped_for_shutdown = true;
                    }
                } else if !want_extract && !shutting_down {
                    if is_file && is_extractable_archive_name(&fname) {
                        skipped_disabled = true;
                        if !it.password_protected {
                            check_enc_only = Some(final_path.to_path_buf());
                        }
                    } else if is_dir && !pre_dir_targets.is_empty() {
                        skipped_disabled = true;
                    }
                }
            }
        }

        // Guard guarantees `extracting_sets` is always released even on panic/early return,
        // and is returned inside `ExtractOutcome` so the caller can release it inside `downloads.write()`.
        let set_guard = ExtractingSetGuard::new(Arc::clone(&self.coord), claimed_set_key);

        if let Some(enc_path) = check_enc_only {
            let is_enc = match self.runtime_handle() {
                Some(rt) => rt
                    .spawn_blocking(move || detect_archive_file_encryption(&enc_path) == Some(true))
                    .await
                    .unwrap_or(false),
                None => detect_archive_file_encryption(&enc_path) == Some(true),
            };
            let mut password_prompt_filename = None;
            if is_enc
                && !cancel_token.load(Ordering::Acquire)
                && !self.shutting_down.load(Ordering::Acquire)
            {
                let mut map = self.downloads.write();
                if self.is_current_worker(download_id, run_id)
                    && let Some(it) = map.get_mut(download_id)
                {
                    it.password_protected = true;
                    self.persist_download(it, false);
                    password_prompt_filename = Some(it.filename.clone());
                }
            }
            return Ok(ExtractOutcome {
                warning: String::new(),
                extracted_dir: String::new(),
                password_prompt_filename,
                set_guard,
                remaining_targets: Vec::new(),
                succeeded_targets: Vec::new(),
                split_base_for_siblings: None,
                tried_passwords: HashSet::new(),
                password_retries: 0,
                password_failed: false,
                skipped_for_shutdown: false,
                skipped_disabled,
            });
        }

        if extract_targets.is_empty() {
            return Ok(ExtractOutcome {
                warning: String::new(),
                extracted_dir: String::new(),
                password_prompt_filename: None,
                set_guard,
                remaining_targets: Vec::new(),
                succeeded_targets: Vec::new(),
                split_base_for_siblings: None,
                tried_passwords: HashSet::new(),
                password_retries: 0,
                password_failed: false,
                skipped_for_shutdown,
                skipped_disabled,
            });
        }

        if self.runtime_handle().is_none() {
            warn!(
                download_id = %download_id,
                "maybe_extract_completed called without a Tokio runtime handle; skipping extraction"
            );
            return Ok(ExtractOutcome {
                warning: String::new(),
                extracted_dir: String::new(),
                password_prompt_filename: None,
                set_guard,
                remaining_targets: Vec::new(),
                succeeded_targets: Vec::new(),
                split_base_for_siblings: None,
                tried_passwords: HashSet::new(),
                password_retries: 0,
                password_failed: false,
                skipped_for_shutdown: false,
                skipped_disabled: false,
            });
        }

        // Transition status to Extracting
        {
            let mut map = self.downloads.write();
            if let Some(it) = map.get_mut(download_id)
                && self.is_current_worker(download_id, run_id)
            {
                it.status = DownloadStatus::Extracting;
                it.speed_bps = 0.0;
                it.eta_seconds = 0;
                self.persist_download(it, false);
            }
        }
        self.emit_downloads_updated(true);

        let mut outcome = ExtractOutcome {
            warning: String::new(),
            extracted_dir: String::new(),
            password_prompt_filename: None,
            set_guard,
            remaining_targets: extract_targets,
            succeeded_targets: Vec::new(),
            split_base_for_siblings,
            tried_passwords: HashSet::new(),
            password_retries: 0,
            password_failed: false,
            skipped_for_shutdown: false,
            skipped_disabled: false,
        };

        self.run_auto_extract_targets(download_id, run_id, &mut outcome, cancel_token)
            .await?;

        Ok(outcome)
    }

    async fn run_auto_extract_targets(
        self: &Arc<Self>,
        download_id: &str,
        run_id: u64,
        outcome: &mut ExtractOutcome,
        cancel_token: &CancelToken,
    ) -> NetResult<()> {
        let Some(rt) = self.runtime_handle() else {
            outcome.remaining_targets.clear();
            return Ok(());
        };
        let cancel_notify: Option<Arc<Notify>> =
            self.coord.lock().worker_cancel_notify(download_id);

        outcome.warning.clear();
        outcome.password_prompt_filename = None;
        outcome.password_failed = false;

        let mut idx = 0usize;
        while idx < outcome.remaining_targets.len() {
            let cancelled = cancel_token.load(Ordering::Acquire);
            if self.shutting_down.load(Ordering::Acquire) {
                // Leave status='extracting' in DB so startup crash-recovery promotes cleanly
                return Err(NetError::Paused);
            }
            if cancelled || !self.is_current_worker(download_id, run_id) {
                let key = outcome.set_guard.key().to_string();
                outcome.set_guard.release();
                self.evict_tried_set_password(&key, Some(&outcome.tried_passwords));
                return Err(NetError::Cancelled);
            }

            let target = outcome.remaining_targets[idx].clone();

            // Detect encryption before extracting
            let t_enc = target.clone();
            let enc_detected = rt
                .spawn_blocking(move || detect_archive_file_encryption(&t_enc) == Some(true))
                .await
                .unwrap_or(false);
            if enc_detected && !cancel_token.load(Ordering::Acquire) {
                let mut map = self.downloads.write();
                if self.is_current_worker(download_id, run_id)
                    && let Some(it) = map.get_mut(download_id)
                    && !it.password_protected
                {
                    it.password_protected = true;
                    self.persist_download(it, false);
                }
            }

            let set_k_opt = if outcome.set_guard.key().is_empty() {
                None
            } else {
                Some(outcome.set_guard.key())
            };
            let combined_cancel = Arc::clone(cancel_token);
            let shutdown_ref = Arc::clone(&self.shutting_down);
            let cn_ref = cancel_notify.clone();
            let rt_for_extract = rt.clone();
            let run_extract = |pwds: Vec<String>, arc_path: PathBuf| {
                let cc = Arc::clone(&combined_cancel);
                let sd = Arc::clone(&shutdown_ref);
                let cn = cn_ref.clone();
                let rt_run = rt_for_extract.clone();
                async move {
                    let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let watcher_cc = Arc::clone(&cc);
                    let watcher_sd = Arc::clone(&sd);
                    let watcher_out = Arc::clone(&cancel_flag);
                    let watcher = rt_run.spawn(async move {
                        while !watcher_out.load(Ordering::Relaxed) {
                            let notified = cn.as_ref().map(|n| n.notified());
                            tokio::pin!(notified);
                            if let Some(n) = notified.as_mut().as_pin_mut() {
                                n.enable();
                            }
                            if watcher_cc.load(Ordering::Acquire)
                                || watcher_sd.load(Ordering::Acquire)
                            {
                                watcher_out.store(true, Ordering::Release);
                                break;
                            }
                            tokio::select! {
                                biased;
                                _ = async {
                                    if let Some(n) = notified.as_pin_mut() {
                                        n.await;
                                    } else {
                                        std::future::pending::<()>().await;
                                    }
                                } => {}
                                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                            }
                        }
                    });
                    let opts = ExtractOptions {
                        passwords: pwds,
                        cancel_token: Some(Arc::clone(&cancel_flag)),
                        disable_external_tools: false,
                    };
                    let res = rt_run
                        .spawn_blocking(move || extract_archive(&arc_path, &opts))
                        .await
                        .map_err(|e| ArchiveError::Failed(format!("Extraction panicked: {e}")))?;
                    cancel_flag.store(true, Ordering::Release);
                    watcher.abort();
                    let _ = watcher.await;
                    res
                }
            };

            let mut attempt_pwds = self.candidate_passwords_for(download_id, set_k_opt);
            let res = loop {
                for pw in &attempt_pwds {
                    outcome.tried_passwords.insert(pw.clone());
                }
                match run_extract(attempt_pwds.clone(), target.clone()).await {
                    Ok(dir_opt) => break Ok(dir_opt),
                    Err(
                        e @ (ArchiveError::PasswordRequired(_) | ArchiveError::WrongPassword(_)),
                    ) => {
                        if cancel_token.load(Ordering::Acquire)
                            || self.shutting_down.load(Ordering::Acquire)
                            || !self.is_current_worker(download_id, run_id)
                        {
                            break Err(ArchiveError::Cancelled);
                        }
                        let retry_pwds = self.candidate_passwords_for(download_id, set_k_opt);
                        let has_untried = retry_pwds
                            .iter()
                            .any(|p| !outcome.tried_passwords.contains(p));
                        if outcome.password_retries < MAX_MID_EXTRACT_PW_RETRIES
                            && has_untried
                            && !retry_pwds.is_empty()
                        {
                            attempt_pwds = retry_pwds;
                            outcome.password_retries += 1;
                            continue;
                        }
                        break Err(e);
                    }
                    Err(other) => break Err(other),
                }
            };

            match res {
                Ok(Some(dir)) => {
                    outcome.extracted_dir = dir.to_string_lossy().into_owned();
                    outcome.succeeded_targets.push((target, dir));
                    idx += 1;
                }
                Ok(None) => {
                    idx += 1;
                }
                Err(ArchiveError::Cancelled) => {
                    if self.shutting_down.load(Ordering::Acquire) {
                        return Err(NetError::Paused);
                    }
                    let key = outcome.set_guard.key().to_string();
                    outcome.set_guard.release();
                    self.evict_tried_set_password(&key, Some(&outcome.tried_passwords));
                    return Err(NetError::Cancelled);
                }
                Err(ArchiveError::PasswordRequired(msg))
                | Err(ArchiveError::WrongPassword(msg)) => {
                    if !cancel_token.load(Ordering::Acquire)
                        && !self.shutting_down.load(Ordering::Acquire)
                    {
                        let mut map = self.downloads.write();
                        if self.is_current_worker(download_id, run_id)
                            && let Some(it) = map.get_mut(download_id)
                        {
                            it.password_protected = true;
                            self.persist_download(it, false);
                            outcome.password_prompt_filename = Some(it.filename.clone());
                        }
                    }
                    outcome.password_failed = true;
                    outcome.warning = format!(
                        "Download saved, but extraction failed: {}",
                        msg.chars().take(220).collect::<String>()
                    );
                    break;
                }
                Err(e) => {
                    outcome.warning = format!(
                        "Download saved, but extraction failed: {}",
                        e.to_string().chars().take(220).collect::<String>()
                    );
                    break;
                }
            }
        }

        if idx > 0 {
            outcome.remaining_targets.drain(0..idx);
        }

        let cancelled = cancel_token.load(Ordering::Acquire);
        let shutting_down = self.shutting_down.load(Ordering::Acquire);
        if outcome.warning.is_empty()
            && !outcome.extracted_dir.is_empty()
            && (!cancelled || shutting_down)
            && self.is_current_worker(download_id, run_id)
        {
            if let Some((ref parent, ref base_key)) = outcome.split_base_for_siblings {
                self.clear_sibling_archive_flags(
                    parent,
                    base_key,
                    download_id,
                    &outcome.extracted_dir,
                );
            }
            if !cancelled
                && !shutting_down
                && !outcome.succeeded_targets.is_empty()
                && self.settings.read().delete_archive_after_extract
            {
                let save_dir_opt = self
                    .downloads
                    .read()
                    .get(download_id)
                    .map(|it| PathBuf::from(&it.save_dir));
                if let Some(save_dir) = save_dir_opt {
                    let eng = Arc::clone(self);
                    let sources = std::mem::take(&mut outcome.succeeded_targets);
                    let _ = rt
                        .spawn_blocking(move || {
                            eng.delete_extracted_source_archives(&save_dir, &sources);
                        })
                        .await;
                }
            }
        }

        Ok(())
    }

    /// Supply a password for an encrypted archive download, optionally saving it to
    /// `settings.archive_passwords`, and trigger immediate extraction if the archive is ready on disk.
    pub async fn set_archive_password(
        self: &Arc<Self>,
        id: &str,
        password: &str,
        save_to_list: bool,
    ) -> ArchivePasswordOutcome {
        if self.shutting_down.load(Ordering::Acquire) {
            return ArchivePasswordOutcome {
                ok: false,
                settings_updated: false,
                extracting: false,
                error: Some("Application is shutting down.".into()),
            };
        }
        let clean_pw = password
            .trim_matches(|c| c == '\r' || c == '\n')
            .to_string();
        if clean_pw.is_empty() {
            return ArchivePasswordOutcome {
                ok: false,
                settings_updated: false,
                extracting: false,
                error: Some("Archive password cannot be empty.".into()),
            };
        }

        let rt_opt = self.runtime_handle();
        let mut settings_updated = false;
        let mut extract_targets: Vec<PathBuf> = Vec::new();
        let mut extract_set_key = String::new();
        let mut split_base: Option<(PathBuf, String)> = None;
        let mut already_extracting = false;
        let mut extract_task_reg = None;
        let mut save_root_for_cleanup = PathBuf::new();
        let mut applied = false;

        // Pre-canonicalize distinct save_dir paths & inspect archive filesystem state OUTSIDE
        // `downloads.write()` so nested locks are never held across disk or SQLite settings I/O.
        for _attempt in 0..3 {
            let (snap_filename, snap_save_dir, distinct_dirs) = {
                let downloads = self.downloads.read();
                let Some(it) = downloads.get(id) else {
                    return ArchivePasswordOutcome {
                        ok: false,
                        settings_updated: false,
                        extracting: false,
                        error: Some(format!("Download not found: {id}")),
                    };
                };
                let dirs: HashSet<String> =
                    downloads.values().map(|d| d.save_dir.clone()).collect();
                (it.filename.clone(), it.save_dir.clone(), dirs)
            };

            let mut dir_cache: HashMap<String, String> =
                HashMap::with_capacity(distinct_dirs.len() + 2);
            for sd in distinct_dirs {
                dir_cache.insert(sd.clone(), canonical_dir_string(Path::new(&sd)));
            }
            let save_root = PathBuf::from(&snap_save_dir);
            let save_canon = canonical_dir_string_cached(&mut dir_cache, &snap_save_dir);
            let cand_path = save_root.join(sanitize_filename(&snap_filename));
            let fp_long = win_long_fs_path(&cand_path);
            let meta = fs::symlink_metadata(&fp_long).ok();
            let is_file = meta
                .as_ref()
                .map(|m| !m.file_type().is_symlink() && m.is_file())
                .unwrap_or(false);
            let is_dir = meta
                .as_ref()
                .map(|m| !m.file_type().is_symlink() && m.is_dir())
                .unwrap_or(false);
            let single_file_set_k = if is_file && is_extractable_archive_name(&snap_filename) {
                fs::canonicalize(&fp_long)
                    .unwrap_or_else(|_| cand_path.clone())
                    .to_string_lossy()
                    .into_owned()
            } else {
                String::new()
            };
            let pre_entries = list_dir_entry_names(&save_root);
            let pre_multipart_group = if is_file && is_extractable_archive_name(&snap_filename) {
                find_multipart_group(&cand_path)
            } else {
                Vec::new()
            };
            let pre_dir_targets = if is_dir {
                find_top_level_archives_in_dir(&cand_path)
            } else {
                Vec::new()
            };
            let pre_dir_set_k = if is_dir {
                format!("dir::{}", canonical_dir_string(&cand_path))
            } else {
                String::new()
            };

            let mut need_retry = false;
            {
                let mut downloads = self.downloads.write();
                if self.shutting_down.load(Ordering::Acquire) {
                    return ArchivePasswordOutcome {
                        ok: false,
                        settings_updated: false,
                        extracting: false,
                        error: Some("Application is shutting down.".into()),
                    };
                }
                let item_status = match downloads.get(id) {
                    Some(it) => {
                        if it.filename != snap_filename || it.save_dir != snap_save_dir {
                            need_retry = true;
                            DownloadStatus::Queued
                        } else {
                            it.status
                        }
                    }
                    None => {
                        return ArchivePasswordOutcome {
                            ok: false,
                            settings_updated: false,
                            extracting: false,
                            error: Some(format!("Download not found: {id}")),
                        };
                    }
                };
                if !need_retry {
                    save_root_for_cleanup = save_root.clone();
                    let sibling_names: HashSet<String> = downloads
                        .values()
                        .filter(|d| {
                            canonical_dir_string_cached(&mut dir_cache, &d.save_dir) == save_canon
                        })
                        .map(|d| d.filename.clone())
                        .collect();

                    let split_info = split_set_info_for_name_with_entries(
                        &snap_filename,
                        &save_root,
                        &sibling_names,
                        Some(&pre_entries),
                    );
                    let split_key_opt = split_info
                        .as_ref()
                        .map(|(bk, _)| format!("{save_canon}::{bk}"));

                    // Global lock order: `downloads -> coord`.
                    // Holding `downloads.write()` + `coord.lock()` across password writes,
                    // `extracting_sets` claim, and auxiliary task registration guarantees atomic
                    // handoff with active extractors. Disk inspection, `settings.write()`, and
                    // `db.save_settings()` happen OUTSIDE!
                    {
                        let mut coord = self.coord.lock();
                        coord.set_item_password(id, clean_pw.clone());
                        if let Some(ref sk) = split_key_opt {
                            coord.set_passwords.insert(sk.clone(), clean_pw.clone());
                        }
                        if let Some(item) = downloads.get_mut(id) {
                            item.password_protected = true;
                        }

                        // Never spawn a competing manual extraction while the primary worker is still in
                        // `Downloading` (even if `downloaded_ready` is already true).
                        let want_extract_now = item_status == DownloadStatus::Completed
                            || (item_status == DownloadStatus::Extracting
                                && coord.is_downloaded_ready(id));

                        if want_extract_now {
                            if rt_opt.is_none() {
                                warn!(
                                    download_id = %id,
                                    "set_archive_password called without a Tokio runtime handle; password saved without launching extraction"
                                );
                                if let Some(it2) = downloads.get_mut(id) {
                                    self.persist_download(it2, false);
                                }
                            } else {
                                if is_file && is_extractable_archive_name(&snap_filename) {
                                    if let Some((ref base_key, _)) = split_info {
                                        let set_k = format!("{save_canon}::{base_key}");
                                        if coord.extracting_sets.contains(&set_k) {
                                            already_extracting = true;
                                        } else if let Some(vol1) = self
                                            .find_ready_multipart_volume1_locked_cached(
                                                &cand_path,
                                                base_key,
                                                id,
                                                &downloads,
                                                &coord,
                                                &mut dir_cache,
                                                Some(&pre_entries),
                                                Some(&pre_multipart_group),
                                            )
                                        {
                                            coord.extracting_sets.insert(set_k.clone());
                                            extract_set_key = set_k;
                                            split_base =
                                                Some((save_root.clone(), base_key.clone()));
                                            extract_targets.push(vol1);
                                        }
                                    } else if coord.extracting_sets.contains(&single_file_set_k) {
                                        already_extracting = true;
                                    } else {
                                        coord.extracting_sets.insert(single_file_set_k.clone());
                                        extract_set_key = single_file_set_k;
                                        extract_targets.push(cand_path.clone());
                                    }
                                } else if is_dir && !pre_dir_targets.is_empty() {
                                    if coord.extracting_sets.contains(&pre_dir_set_k) {
                                        already_extracting = true;
                                    } else {
                                        coord.extracting_sets.insert(pre_dir_set_k.clone());
                                        extract_set_key = pre_dir_set_k;
                                        extract_targets = pre_dir_targets;
                                    }
                                }

                                if !extract_targets.is_empty() {
                                    if let Some(it2) = downloads.get_mut(id) {
                                        it2.status = DownloadStatus::Extracting;
                                        it2.error.clear();
                                        self.persist_download(it2, false);
                                    }
                                    let run_id = self.next_run_id.fetch_add(1, Ordering::SeqCst);
                                    let (pt, ct, cn, eg) =
                                        coord.register_auxiliary_task(id, run_id);
                                    extract_task_reg = Some((run_id, pt, ct, cn, eg));
                                } else if let Some(it2) = downloads.get_mut(id) {
                                    self.persist_download(it2, false);
                                }
                            }
                        } else if let Some(item) = downloads.get_mut(id) {
                            item.auto_extract = true;
                            self.persist_download(item, false);
                        }

                        // When extraction could not launch immediately (either because this volume is
                        // still unfinished or because sibling multi-part volumes are still unfinished),
                        // propagate `auto_extract = true` to every unfinished sibling in the same split
                        // set so whichever volume finishes last triggers automatic extraction even when
                        // global `settings.auto_extract` is `false`.
                        if extract_targets.is_empty()
                            && !already_extracting
                            && let Some((ref base_key, _)) = split_info
                        {
                            for sib in downloads.values_mut() {
                                if matches!(
                                    sib.status,
                                    DownloadStatus::Completed | DownloadStatus::Extracting
                                ) {
                                    continue;
                                }
                                if sib.id == id && !want_extract_now {
                                    continue;
                                }
                                if canonical_dir_string_cached(&mut dir_cache, &sib.save_dir)
                                    != save_canon
                                {
                                    continue;
                                }
                                if let Some((bk, _)) = split_set_info_for_name_with_entries(
                                    &sib.filename,
                                    &save_root,
                                    &sibling_names,
                                    Some(&pre_entries),
                                ) && bk == *base_key
                                {
                                    sib.auto_extract = true;
                                    self.persist_download(sib, false);
                                }
                            }
                        }
                    }
                }
            }
            if !need_retry {
                applied = true;
                break;
            }
        }

        if !applied {
            return ArchivePasswordOutcome {
                ok: false,
                settings_updated: false,
                extracting: false,
                error: Some("Download changed while saving password; please retry.".into()),
            };
        }

        // Persist newly saved archive password to settings strictly OUTSIDE `downloads.write()`,
        // serialized with concurrent `update_settings` calls via `settings_persist_lock`.
        if save_to_list {
            let _persist_guard = self.settings_persist_lock.lock();
            let to_save = {
                let mut s = self.settings.write();
                if !s.archive_passwords.contains(&clean_pw) {
                    let prev = s.clone();
                    s.archive_passwords.push(clean_pw.clone());
                    s.sanitize();
                    Some((prev, s.clone()))
                } else {
                    None
                }
            };
            if let Some((prev_s, new_s)) = to_save {
                match self.persist_settings(&new_s) {
                    Ok(()) => {
                        settings_updated = true;
                    }
                    Err(_) => {
                        *self.settings.write() = prev_s;
                        settings_updated = false;
                    }
                }
            }
        }

        self.emit_downloads_updated(true);

        let spawned_extract = !extract_targets.is_empty();
        if let (Some(rt), Some((run_id, _pause_tok, cancel_tok, cancel_notify, exit_guard))) =
            (rt_opt, extract_task_reg)
        {
            let eng = Arc::clone(self);
            let did = id.to_string();
            let set_k = extract_set_key.clone();
            let rt_inner = rt.clone();
            rt.spawn(async move {
                let _task_guard =
                    ActiveTaskGuard::auxiliary(Arc::clone(&eng), did.clone(), run_id, exit_guard);
                let mut set_guard =
                    ExtractingSetGuard::new(Arc::clone(&eng.coord), set_k.clone());
                let mut extracted_dir = String::new();
                let mut succeeded_targets: Vec<(PathBuf, PathBuf)> = Vec::new();
                let mut tried_pwds: HashSet<String> = HashSet::new();
                let mut retries = 0usize;
                let mut idx = 0usize;

                let run_extract = |pwds: Vec<String>, arc_path: PathBuf| {
                    let rt_run = rt_inner.clone();
                    let cc = Arc::clone(&cancel_tok);
                    let cn = Arc::clone(&cancel_notify);
                    let sd = Arc::clone(&eng.shutting_down);
                    async move {
                        let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                        let watcher_cc = Arc::clone(&cc);
                        let watcher_sd = Arc::clone(&sd);
                        let watcher_out = Arc::clone(&cancel_flag);
                        let watcher = rt_run.spawn(async move {
                            while !watcher_out.load(Ordering::Relaxed) {
                                let notified = cn.notified();
                                tokio::pin!(notified);
                                notified.as_mut().enable();
                                if watcher_cc.load(Ordering::Acquire)
                                    || watcher_sd.load(Ordering::Acquire)
                                {
                                    watcher_out.store(true, Ordering::Release);
                                    break;
                                }
                                tokio::select! {
                                    biased;
                                    _ = notified => {}
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                                }
                            }
                        });
                        let opts = ExtractOptions {
                            passwords: pwds,
                            cancel_token: Some(Arc::clone(&cancel_flag)),
                            disable_external_tools: false,
                        };
                        let res = rt_run
                            .spawn_blocking(move || extract_archive(&arc_path, &opts))
                            .await
                            .map_err(|e| ArchiveError::Failed(format!("Extraction panicked: {e}")))?;
                        cancel_flag.store(true, Ordering::Release);
                        watcher.abort();
                        let _ = watcher.await;
                        res
                    }
                };

                loop {
                    let mut err_out: Option<String> = None;
                    let mut password_failed = false;

                    while idx < extract_targets.len() {
                        let cancelled = cancel_tok.load(Ordering::Acquire);
                        if eng.shutting_down.load(Ordering::Acquire) {
                            return;
                        }
                        if cancelled || !eng.downloads.read().contains_key(&did) {
                            let key = set_guard.key().to_string();
                            set_guard.release();
                            eng.evict_tried_set_password(&key, Some(&tried_pwds));
                            return;
                        }

                        let arc = extract_targets[idx].clone();
                        let set_k_opt = if set_guard.key().is_empty() {
                            None
                        } else {
                            Some(set_guard.key())
                        };
                        let mut attempt_pwds = eng.candidate_passwords_for(&did, set_k_opt);
                        let res = loop {
                            for pw in &attempt_pwds {
                                tried_pwds.insert(pw.clone());
                            }
                            match run_extract(attempt_pwds.clone(), arc.clone()).await {
                                Ok(dir_opt) => break Ok(dir_opt),
                                Err(
                                    e @ (ArchiveError::PasswordRequired(_)
                                    | ArchiveError::WrongPassword(_)),
                                ) => {
                                    if cancel_tok.load(Ordering::Acquire)
                                        || eng.shutting_down.load(Ordering::Acquire)
                                    {
                                        break Err(ArchiveError::Cancelled);
                                    }
                                    let retry_pwds = eng.candidate_passwords_for(&did, set_k_opt);
                                    let has_untried =
                                        retry_pwds.iter().any(|p| !tried_pwds.contains(p));
                                    if retries < MAX_MID_EXTRACT_PW_RETRIES
                                        && has_untried
                                        && !retry_pwds.is_empty()
                                    {
                                        attempt_pwds = retry_pwds;
                                        retries += 1;
                                        continue;
                                    }
                                    break Err(e);
                                }
                                Err(other) => break Err(other),
                            }
                        };

                        match res {
                            Ok(Some(dir)) => {
                                extracted_dir = dir.to_string_lossy().into_owned();
                                succeeded_targets.push((arc, dir));
                                idx += 1;
                            }
                            Ok(None) => {
                                idx += 1;
                            }
                            Err(ArchiveError::Cancelled) => {
                                let key = set_guard.key().to_string();
                                set_guard.release();
                                if !eng.shutting_down.load(Ordering::Acquire) {
                                    eng.evict_tried_set_password(&key, Some(&tried_pwds));
                                }
                                return;
                            }
                            Err(
                                e @ (ArchiveError::PasswordRequired(_)
                                | ArchiveError::WrongPassword(_)),
                            ) => {
                                password_failed = true;
                                err_out = Some(e.to_string());
                                break;
                            }
                            Err(e) => {
                                err_out = Some(e.to_string());
                                break;
                            }
                        }
                    }

                    let still_extracting = !cancel_tok.load(Ordering::Acquire)
                        && !eng.shutting_down.load(Ordering::Acquire)
                        && eng
                            .downloads
                            .read()
                            .get(&did)
                            .is_some_and(|it| it.status == DownloadStatus::Extracting);
                    if err_out.is_none()
                        && !extracted_dir.is_empty()
                        && !succeeded_targets.is_empty()
                        && still_extracting
                        && eng.settings.read().delete_archive_after_extract
                    {
                        let eng_del = Arc::clone(&eng);
                        let save_root_del = save_root_for_cleanup.clone();
                        let sources = std::mem::take(&mut succeeded_targets);
                        let _ = rt_inner
                            .spawn_blocking(move || {
                                eng_del.delete_extracted_source_archives(
                                    &save_root_del,
                                    &sources,
                                );
                            })
                            .await;
                    }
                    match eng.finalize_manual_archive_extraction(
                        &did,
                        &cancel_tok,
                        &mut set_guard,
                        err_out,
                        &extracted_dir,
                        split_base.clone(),
                        password_failed,
                        &tried_pwds,
                        retries < MAX_MID_EXTRACT_PW_RETRIES,
                    ) {
                        ManualFinalizeOutcome::RetryWithNewPassword => {
                            retries += 1;
                            continue;
                        }
                        ManualFinalizeOutcome::Finalized | ManualFinalizeOutcome::Skipped => break,
                    }
                }
            });
        }

        ArchivePasswordOutcome {
            ok: true,
            settings_updated,
            extracting: spawned_extract || already_extracting,
            error: None,
        }
    }

    /// Atomically finalize a `set_archive_password` extraction result under `self.downloads.write()`,
    /// releasing `set_guard` BEFORE dropping `downloads.write()` and BEFORE emitting any toast or
    /// `DownloadsUpdated`, while re-checking cancellation, shutdown, and `DownloadStatus::Extracting`
    /// so concurrent `redownload_item`, `remove_download`, or shutdown transitions are never overwritten.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finalize_manual_archive_extraction(
        &self,
        did: &str,
        cancel_tok: &CancelToken,
        set_guard: &mut ExtractingSetGuard,
        err_out: Option<String>,
        extracted_dir: &str,
        split_base: Option<(PathBuf, String)>,
        password_failed: bool,
        tried_pwds: &HashSet<String>,
        can_retry: bool,
    ) -> ManualFinalizeOutcome {
        let saved_passwords = self.settings.read().archive_passwords.clone();
        let (outcome, fname_opt, is_error, was_shutting_down, completed_record_bytes) = {
            let mut map = self.downloads.write();
            // Load `cancel_tok` BEFORE `shutting_down` so `shutdown()`'s
            // `shutting_down=true -> cancel_tok=true` ordering never misclassifies shutdown as cancel.
            let cancelled = cancel_tok.load(Ordering::Acquire);
            let shutting_down = self.shutting_down.load(Ordering::Acquire);
            if cancelled && !shutting_down {
                let key = set_guard.key().to_string();
                set_guard.release();
                self.evict_tried_set_password(
                    &key,
                    if password_failed {
                        Some(tried_pwds)
                    } else {
                        None
                    },
                );
                (ManualFinalizeOutcome::Skipped, None, false, false, None)
            } else if let Some(it) = map.get_mut(did)
                && it.status == DownloadStatus::Extracting
            {
                let set_k_opt = if set_guard.key().is_empty() {
                    None
                } else {
                    Some(set_guard.key())
                };
                if !shutting_down && password_failed && can_retry {
                    let retry_pwds =
                        self.candidate_passwords_with_saved(did, set_k_opt, &saved_passwords);
                    if retry_pwds.iter().any(|p| !tried_pwds.contains(p)) {
                        // Keep `set_guard` and `Extracting` status so caller retries immediately.
                        return ManualFinalizeOutcome::RetryWithNewPassword;
                    }
                }

                // Atomically release `set_guard` and evict tried transient `set_passwords`
                // strictly INSIDE `downloads.write()`, BEFORE dropping locks or emitting events.
                let key = set_guard.key().to_string();
                set_guard.release();
                self.evict_tried_set_password(
                    &key,
                    if password_failed {
                        Some(tried_pwds)
                    } else {
                        None
                    },
                );

                let was_never_completed = it.completed_at.is_none();
                if was_never_completed {
                    it.completed_at = Some(unix_now_f64());
                }
                let record_bytes =
                    was_never_completed.then(|| it.total_bytes.max(it.downloaded_bytes));

                if let Some(ref err_msg) = err_out {
                    it.status = DownloadStatus::Completed;
                    it.password_protected = true;
                    it.error = format!(
                        "Download saved, but extraction failed: {}",
                        err_msg.chars().take(220).collect::<String>()
                    );
                    self.persist_download(it, false);
                    (
                        ManualFinalizeOutcome::Finalized,
                        Some(it.filename.clone()),
                        true,
                        shutting_down,
                        record_bytes,
                    )
                } else {
                    it.status = DownloadStatus::Completed;
                    it.error.clear();
                    it.auto_extract = true;
                    if !extracted_dir.is_empty() {
                        it.extracted_dir = extracted_dir.to_string();
                    }
                    self.persist_download(it, false);
                    (
                        ManualFinalizeOutcome::Finalized,
                        Some(it.filename.clone()),
                        false,
                        shutting_down,
                        record_bytes,
                    )
                }
            } else {
                let key = set_guard.key().to_string();
                set_guard.release();
                self.evict_tried_set_password(
                    &key,
                    if password_failed {
                        Some(tried_pwds)
                    } else {
                        None
                    },
                );
                (
                    ManualFinalizeOutcome::Skipped,
                    None,
                    false,
                    shutting_down,
                    None,
                )
            }
        };

        if let Some(bytes) = completed_record_bytes {
            self.record_completed_transfer_stats(bytes);
        }

        // Update sibling archive flags on success (including graceful shutdown); suppress UI
        // toasts & `DownloadsUpdated` emissions while shutting down.
        if let Some(fname) = fname_opt {
            if !is_error && let Some((parent, bk)) = split_base {
                self.clear_sibling_archive_flags(&parent, &bk, did, extracted_dir);
            }
            if !was_shutting_down && !self.shutting_down.load(Ordering::Acquire) {
                if is_error {
                    let err_msg = err_out.as_deref().unwrap_or("");
                    self.emit_toast(
                        "error",
                        "Extraction Failed",
                        format!("{fname}: {}", err_msg.chars().take(180).collect::<String>()),
                        false,
                        "",
                    );
                } else {
                    self.emit_toast(
                        "success",
                        "Archive Extracted",
                        format!("{fname} unpacked successfully."),
                        false,
                        "",
                    );
                }
                self.emit_downloads_updated(true);
            }
        }

        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineEvent;
    use aether_core::models::DownloadItem;
    use std::sync::atomic::AtomicBool;
    use tempfile::tempdir;

    #[tokio::test]
    async fn finalize_manual_archive_extraction_skips_stale_state_on_status_change_cancel_or_shutdown()
     {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

        let mut imp_rx = engine.subscribe_imperative();
        let mut ev_rx = engine.subscribe();

        let make_part = |name: &str, status: DownloadStatus| {
            let mut it = DownloadItem::new(
                format!("https://example.com/{name}"),
                name.into(),
                save_dir.to_string_lossy().into_owned(),
            );
            it.status = status;
            it.error = "Download saved, but extraction failed: wrong password".into();
            it
        };

        // Sibling part2 used to verify `clear_sibling_archive_flags` is skipped on stale abort
        // and runs on valid completion.
        let part1 = make_part("pack.part1.rar", DownloadStatus::Paused);
        let part2 = make_part("pack.part2.rar", DownloadStatus::Completed);
        let id1 = part1.id.clone();
        let id2 = part2.id.clone();
        engine.db.upsert_download(&part1, true).unwrap();
        engine.db.upsert_download(&part2, true).unwrap();
        {
            let mut map = engine.downloads.write();
            map.insert(id1.clone(), part1);
            map.insert(id2.clone(), part2);
        }

        let split_base = Some((save_dir.clone(), "pack".to_string()));
        let cancel_tok = Arc::new(AtomicBool::new(false));

        // 1. Item status changed (e.g. parked to Paused by `redownload_item`) before completion lock:
        //    BOTH success and error branches MUST skip mutating item, DB, sibling flags, and toasts!
        let mut guard1 = ExtractingSetGuard::empty(Arc::clone(&engine.coord));
        let empty_tried = HashSet::new();
        assert_eq!(
            engine.finalize_manual_archive_extraction(
                &id1,
                &cancel_tok,
                &mut guard1,
                None,
                "/tmp/extracted",
                split_base.clone(),
                false,
                &empty_tried,
                false,
            ),
            ManualFinalizeOutcome::Skipped
        );
        assert_eq!(
            engine.finalize_manual_archive_extraction(
                &id1,
                &cancel_tok,
                &mut guard1,
                Some("bad password".into()),
                "",
                split_base.clone(),
                false,
                &empty_tried,
                false,
            ),
            ManualFinalizeOutcome::Skipped
        );
        {
            let map = engine.downloads.read();
            assert_eq!(map.get(&id1).unwrap().status, DownloadStatus::Paused);
            assert!(map.get(&id1).unwrap().extracted_dir.is_empty());
            assert!(
                map.get(&id2)
                    .unwrap()
                    .error
                    .starts_with("Download saved, but extraction failed")
            );
        }
        let db_p1 = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == id1)
            .unwrap();
        assert_eq!(db_p1.status, DownloadStatus::Paused);
        assert!(imp_rx.try_recv().is_err(), "no toast may be emitted");

        // 1b. Non-Extracting status during graceful shutdown (`shutting_down = true`, `cancel_tok = true`)
        //     MUST STILL skip so parked/paused/queued items are never overwritten!
        engine.shutting_down.store(true, Ordering::Release);
        cancel_tok.store(true, Ordering::Release);
        assert_eq!(
            engine.finalize_manual_archive_extraction(
                &id1,
                &cancel_tok,
                &mut guard1,
                None,
                "/tmp/extracted",
                split_base.clone(),
                false,
                &empty_tried,
                false,
            ),
            ManualFinalizeOutcome::Skipped
        );
        assert_eq!(
            engine.downloads.read().get(&id1).unwrap().status,
            DownloadStatus::Paused
        );
        assert!(
            engine
                .downloads
                .read()
                .get(&id1)
                .unwrap()
                .extracted_dir
                .is_empty()
        );
        assert!(imp_rx.try_recv().is_err(), "no toast may be emitted");
        assert!(
            ev_rx.try_recv().is_err(),
            "no DownloadsUpdated may be emitted"
        );
        engine.shutting_down.store(false, Ordering::Release);
        cancel_tok.store(false, Ordering::Release);

        // 2. Status is `Extracting`, but explicit non-shutdown `cancel_tok` is set -> skip!
        {
            let mut map = engine.downloads.write();
            let it = map.get_mut(&id1).unwrap();
            it.status = DownloadStatus::Extracting;
            engine.db.upsert_download(it, false).unwrap();
        }
        cancel_tok.store(true, Ordering::Release);
        assert_eq!(
            engine.finalize_manual_archive_extraction(
                &id1,
                &cancel_tok,
                &mut guard1,
                None,
                "/tmp/extracted",
                split_base.clone(),
                false,
                &empty_tried,
                false,
            ),
            ManualFinalizeOutcome::Skipped
        );
        assert_eq!(
            engine.finalize_manual_archive_extraction(
                &id1,
                &cancel_tok,
                &mut guard1,
                Some("bad password".into()),
                "",
                split_base.clone(),
                false,
                &empty_tried,
                false,
            ),
            ManualFinalizeOutcome::Skipped
        );
        assert_eq!(
            engine.downloads.read().get(&id1).unwrap().status,
            DownloadStatus::Extracting
        );
        assert!(imp_rx.try_recv().is_err(), "no toast may be emitted");
        assert!(
            ev_rx.try_recv().is_err(),
            "no DownloadsUpdated may be emitted"
        );

        // 3a. Graceful `shutdown()` (`shutting_down = true` + `cancel_tok = true`) when
        //     `it.status == Extracting` on extraction failure MUST skip `RetryWithNewPassword`
        //     even if an untried password is present, release `set_guard`, commit `Completed` +
        //     `it.error` + `completed_at` to memory & SQLite, and suppress toasts & `DownloadsUpdated`.
        engine.shutting_down.store(true, Ordering::Release);
        cancel_tok.store(true, Ordering::Release);
        let sd_err_key = format!("{}::pack_err", canonical_dir_string(&save_dir));
        {
            let mut coord = engine.coord.lock();
            coord.extracting_sets.insert(sd_err_key.clone());
            coord.set_item_password(&id1, "untried_during_shutdown".into());
        }
        let mut sd_err_guard =
            ExtractingSetGuard::new(Arc::clone(&engine.coord), sd_err_key.clone());
        assert_eq!(
            engine.finalize_manual_archive_extraction(
                &id1,
                &cancel_tok,
                &mut sd_err_guard,
                Some("Wrong password".into()),
                "",
                split_base.clone(),
                true,
                &empty_tried,
                true,
            ),
            ManualFinalizeOutcome::Finalized
        );
        assert!(
            !engine.coord.lock().extracting_sets.contains(&sd_err_key),
            "shutdown finalization must release extracting_sets"
        );
        drop(sd_err_guard);
        {
            let map = engine.downloads.read();
            let it1 = map.get(&id1).unwrap();
            assert_eq!(it1.status, DownloadStatus::Completed);
            assert!(it1.completed_at.is_some());
            assert!(it1.error.contains("Wrong password"));
        }
        let db_sd_err = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == id1)
            .unwrap();
        assert_eq!(db_sd_err.status, DownloadStatus::Completed);
        assert!(db_sd_err.completed_at.is_some());
        assert!(db_sd_err.error.contains("Wrong password"));
        assert!(imp_rx.try_recv().is_err(), "no toast during shutdown");
        assert!(
            ev_rx.try_recv().is_err(),
            "no DownloadsUpdated during shutdown"
        );

        // 3b. Graceful `shutdown()` (`shutting_down = true` + `cancel_tok = true`) when
        //     `it.status == Extracting` on extraction success MUST commit `Completed` +
        //     `extracted_dir` + `auto_extract = true` + `completed_at` to memory & SQLite,
        //     update sibling archive flags, release `extracting_sets`, and suppress UI emissions!
        {
            let mut map = engine.downloads.write();
            let it1 = map.get_mut(&id1).unwrap();
            it1.status = DownloadStatus::Extracting;
            it1.auto_extract = false;
            it1.extracted_dir.clear();
            it1.completed_at = None;
            it1.error = "Download saved, but extraction failed: wrong password".into();
            engine.db.upsert_download(it1, false).unwrap();
            let it2 = map.get_mut(&id2).unwrap();
            it2.extracted_dir.clear();
            it2.error = "Download saved, but extraction failed: wrong password".into();
            engine.db.upsert_download(it2, false).unwrap();
        }
        let sd_set_key = format!("{}::pack", canonical_dir_string(&save_dir));
        engine
            .coord
            .lock()
            .extracting_sets
            .insert(sd_set_key.clone());
        let mut sd_guard = ExtractingSetGuard::new(Arc::clone(&engine.coord), sd_set_key.clone());
        let sd_ext_out = save_dir.join("pack_sd").to_string_lossy().into_owned();
        assert_eq!(
            engine.finalize_manual_archive_extraction(
                &id1,
                &cancel_tok,
                &mut sd_guard,
                None,
                &sd_ext_out,
                split_base.clone(),
                false,
                &empty_tried,
                false,
            ),
            ManualFinalizeOutcome::Finalized
        );
        assert!(
            !engine.coord.lock().extracting_sets.contains(&sd_set_key),
            "shutdown finalization must release extracting_sets"
        );
        drop(sd_guard);
        {
            let map = engine.downloads.read();
            let it1 = map.get(&id1).unwrap();
            assert_eq!(it1.status, DownloadStatus::Completed);
            assert_eq!(it1.extracted_dir, sd_ext_out);
            assert!(it1.auto_extract);
            assert!(it1.completed_at.is_some());
            assert!(it1.error.is_empty());
            let it2 = map.get(&id2).unwrap();
            assert_eq!(it2.extracted_dir, sd_ext_out);
            assert!(it2.error.is_empty());
        }
        let db_rows_sd = engine.db.load_downloads().unwrap();
        let db_sd_1 = db_rows_sd.iter().find(|d| d.id == id1).unwrap();
        assert_eq!(db_sd_1.status, DownloadStatus::Completed);
        assert_eq!(db_sd_1.extracted_dir, sd_ext_out);
        assert!(db_sd_1.auto_extract);
        assert!(db_sd_1.completed_at.is_some());
        assert!(db_sd_1.error.is_empty());
        let db_sd_2 = db_rows_sd.iter().find(|d| d.id == id2).unwrap();
        assert_eq!(db_sd_2.extracted_dir, sd_ext_out);
        assert!(db_sd_2.error.is_empty());
        assert!(
            imp_rx.try_recv().is_err(),
            "no toast may be emitted on shutdown"
        );
        assert!(
            ev_rx.try_recv().is_err(),
            "no DownloadsUpdated may be emitted on shutdown"
        );

        engine.shutting_down.store(false, Ordering::Release);
        cancel_tok.store(false, Ordering::Release);

        // 4. Valid completion (`Extracting`, `!cancel_tok`, `!shutting_down`) -> releases
        //    `extracting_sets`, transitions to Completed, updates SQLite, clears sibling archive
        //    error in memory & SQLite, emits toast!
        {
            let mut map = engine.downloads.write();
            let it1 = map.get_mut(&id1).unwrap();
            it1.status = DownloadStatus::Extracting;
            it1.extracted_dir.clear();
            it1.error = "Download saved, but extraction failed: wrong password".into();
            engine.db.upsert_download(it1, false).unwrap();
            let it2 = map.get_mut(&id2).unwrap();
            it2.extracted_dir.clear();
            it2.error = "Download saved, but extraction failed: wrong password".into();
            engine.db.upsert_download(it2, false).unwrap();
        }
        let set_key = format!("{}::pack", canonical_dir_string(&save_dir));
        engine.coord.lock().extracting_sets.insert(set_key.clone());
        let mut live_guard = ExtractingSetGuard::new(Arc::clone(&engine.coord), set_key.clone());
        let ext_out = save_dir.join("pack").to_string_lossy().into_owned();
        assert_eq!(
            engine.finalize_manual_archive_extraction(
                &id1,
                &cancel_tok,
                &mut live_guard,
                None,
                &ext_out,
                split_base,
                false,
                &empty_tried,
                false,
            ),
            ManualFinalizeOutcome::Finalized
        );
        assert!(
            !engine.coord.lock().extracting_sets.contains(&set_key),
            "extracting_sets must already be released before finalize_manual_archive_extraction returns"
        );
        drop(live_guard);
        {
            let map = engine.downloads.read();
            let it1 = map.get(&id1).unwrap();
            assert_eq!(it1.status, DownloadStatus::Completed);
            assert_eq!(it1.extracted_dir, ext_out);
            assert!(it1.error.is_empty());
            let it2 = map.get(&id2).unwrap();
            assert_eq!(it2.extracted_dir, ext_out);
            assert!(it2.error.is_empty());
        }
        let db_rows = engine.db.load_downloads().unwrap();
        let db_it2 = db_rows.iter().find(|d| d.id == id2).unwrap();
        assert_eq!(db_it2.extracted_dir, ext_out);
        assert!(db_it2.error.is_empty());

        let mut saw_success_toast = false;
        while let Ok(ev) = imp_rx.try_recv() {
            if let EngineEvent::Toast { kind, title, .. } = ev
                && kind == "success"
                && title == "Archive Extracted"
            {
                saw_success_toast = true;
            }
        }
        assert!(saw_success_toast);

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn finalize_manual_archive_extraction_releases_set_before_emit_so_immediate_retry_spawns()
    {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();
        let arc_path = save_dir.join("secret.zip");
        // Write minimal invalid zip bytes so a spawned extraction runs and exits quickly.
        fs::write(&arc_path, b"not-a-valid-zip-archive").unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());
        let mut imp_rx = engine.subscribe_imperative();

        let mut item = DownloadItem::new(
            "https://example.com/secret.zip".into(),
            "secret.zip".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Extracting;
        let id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(id.clone(), item);

        let set_key = fs::canonicalize(win_long_fs_path(&arc_path))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        engine.coord.lock().extracting_sets.insert(set_key.clone());
        let mut set_guard = ExtractingSetGuard::new(Arc::clone(&engine.coord), set_key.clone());
        let cancel_tok = Arc::new(AtomicBool::new(false));

        // 1. Atomic handoff check: if an untried password arrived before release on a password
        //    failure, `finalize_manual_archive_extraction` must signal RetryWithNewPassword,
        //    retain `set_guard`, and NOT wipe the untried password from `set_passwords`!
        let mut tried = HashSet::new();
        tried.insert("wrong1".to_string());
        {
            let mut coord = engine.coord.lock();
            coord.set_item_password(&id, "corrected2".into());
            coord
                .set_passwords
                .insert(set_key.clone(), "corrected2".into());
        }
        assert_eq!(
            engine.finalize_manual_archive_extraction(
                &id,
                &cancel_tok,
                &mut set_guard,
                Some("Wrong password".into()),
                "",
                None,
                true,
                &tried,
                true,
            ),
            ManualFinalizeOutcome::RetryWithNewPassword
        );
        {
            let coord = engine.coord.lock();
            assert!(coord.extracting_sets.contains(&set_key));
            assert_eq!(
                coord.set_passwords.get(&set_key).map(String::as_str),
                Some("corrected2")
            );
        }
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().status,
            DownloadStatus::Extracting
        );
        assert!(imp_rx.try_recv().is_err(), "no toast while retrying");

        // 2. Once all submitted passwords have been tried, finalization MUST release `set_key`
        //    from `extracting_sets` BEFORE returning / emitting (even while `set_guard` is still
        //    in scope), so an immediate `set_archive_password` spawns a fresh extraction instead
        //    of being silently dropped as `already_extracting`!
        tried.insert("corrected2".to_string());
        assert_eq!(
            engine.finalize_manual_archive_extraction(
                &id,
                &cancel_tok,
                &mut set_guard,
                Some("Wrong password".into()),
                "",
                None,
                true,
                &tried,
                true,
            ),
            ManualFinalizeOutcome::Finalized
        );
        {
            let coord = engine.coord.lock();
            assert!(
                !coord.extracting_sets.contains(&set_key),
                "extracting_sets must be released BEFORE finalize returns (while set_guard is still alive)"
            );
            assert!(
                !coord.set_passwords.contains_key(&set_key),
                "already-tried transient set_passwords entry must be evicted"
            );
        }
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().status,
            DownloadStatus::Completed
        );
        let mut saw_fail_toast = false;
        while let Ok(ev) = imp_rx.try_recv() {
            if let EngineEvent::Toast { kind, title, .. } = ev
                && kind == "error"
                && title == "Extraction Failed"
            {
                saw_fail_toast = true;
            }
        }
        assert!(saw_fail_toast, "expected Extraction Failed toast");

        // Immediately submit another password while `set_guard` is STILL in scope:
        // it MUST spawn a fresh manual extraction task (and NOT be dropped as `already_extracting`).
        let outcome = engine.set_archive_password(&id, "third_try", false).await;
        assert!(outcome.ok);
        assert!(outcome.extracting);
        // Wait for the spawned extraction task to emit its own Extraction Failed toast, proving a
        // fresh task actually ran instead of returning `already_extracting = true` as a no-op.
        let saw_second_toast = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match imp_rx.recv().await {
                    Some(EngineEvent::Toast { kind, title, .. })
                        if kind == "error" && title == "Extraction Failed" =>
                    {
                        return true;
                    }
                    Some(_) => continue,
                    None => return false,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            saw_second_toast,
            "immediate set_archive_password after finalize must spawn a fresh extraction task"
        );

        drop(set_guard);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn set_archive_password_does_not_spawn_while_downloading_even_if_in_ready_ids() {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();
        let arc_path = save_dir.join("in_progress.zip");
        fs::write(&arc_path, b"placeholder-zip-bytes").unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());

        let mut item = DownloadItem::new(
            "https://example.com/in_progress.zip".into(),
            "in_progress.zip".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Downloading;
        item.auto_extract = false;
        let id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(id.clone(), item);
        // Simulate `maybe_extract_completed` having inserted `id` into `downloaded_ready_ids`
        // while the primary worker has not yet transitioned `status` out of `Downloading`.
        engine.coord.lock().set_downloaded_ready(&id, true);

        let out = engine.set_archive_password(&id, "my_pw_123", false).await;
        assert!(out.ok);
        assert!(
            !out.extracting,
            "set_archive_password must NOT spawn manual extraction while status == Downloading"
        );
        {
            let coord = engine.coord.lock();
            assert!(coord.extracting_sets.is_empty());
            assert_eq!(coord.active_task_count(&id), 0);
            assert_eq!(coord.item_password(&id).as_deref(), Some("my_pw_123"));
        }
        {
            let map = engine.downloads.read();
            let it = map.get(&id).unwrap();
            assert_eq!(it.status, DownloadStatus::Downloading);
            assert!(it.auto_extract);
            assert!(it.password_protected);
        }

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn finalize_post_extract_step_returns_run_extract_when_auto_extract_enabled_after_disabled_skip()
     {
        use std::io::{Cursor, Write};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let make_zip = |entry: &str, body: &[u8]| -> Vec<u8> {
            let mut cur = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cur);
                let opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
                zw.start_file(entry, opts).unwrap();
                zw.write_all(body).unwrap();
                zw.finish().unwrap();
            }
            cur.into_inner()
        };

        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());

        // 1. Standalone archive downloaded with `auto_extract = false`:
        //    `maybe_extract_completed` runs `check_enc_only` and sets `skipped_disabled = true`.
        //    Then user submits a password while `status == Downloading` (flipping `auto_extract = true`),
        //    so `finalize_post_extract_step` MUST return `PostExtractDecision::RunExtract`!
        let arc_path = save_dir.join("late_pw.zip");
        fs::write(
            &arc_path,
            make_zip("hello.txt", b"extracted-after-late-enable"),
        )
        .unwrap();

        let mut item = DownloadItem::new(
            "https://example.com/late_pw.zip".into(),
            "late_pw.zip".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Downloading;
        item.auto_extract = false;
        let id = item.id.clone();
        engine.db.upsert_download(&item, true).unwrap();
        engine.downloads.write().insert(id.clone(), item);

        let reg = engine.register_worker_task(&id);
        let guard =
            ActiveTaskGuard::worker(Arc::clone(&engine), id.clone(), reg.run_id, reg.exit_guard);

        let mut outcome = engine
            .maybe_extract_completed(&id, reg.run_id, &arc_path, &reg.cancel_token)
            .await
            .expect("maybe_extract_completed must succeed");
        assert!(
            outcome.skipped_disabled,
            "archive skipped because auto_extract == false must set skipped_disabled = true"
        );
        assert!(outcome.extracted_dir.is_empty());

        // User submits archive password while `status == Downloading` (sets `auto_extract = true`,
        // does not spawn a competing manual task).
        let pw_res = engine.set_archive_password(&id, "late_pw_123", false).await;
        assert!(pw_res.ok);
        assert!(!pw_res.extracting);
        assert!(engine.downloads.read().get(&id).unwrap().auto_extract);

        // `finalize_post_extract_step` MUST signal `RunExtract` instead of committing Completed!
        let dec1 =
            engine.finalize_post_extract_step(&id, reg.run_id, &reg.cancel_token, &mut outcome);
        assert!(
            matches!(dec1, PostExtractDecision::RunExtract),
            "expected PostExtractDecision::RunExtract when auto_extract flipped true after skipped_disabled"
        );
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().status,
            DownloadStatus::Downloading
        );

        // Re-running `maybe_extract_completed` now extracts the archive and clears `skipped_disabled`.
        let mut outcome2 = engine
            .maybe_extract_completed(&id, reg.run_id, &arc_path, &reg.cancel_token)
            .await
            .expect("re-run maybe_extract_completed must succeed");
        assert!(!outcome2.skipped_disabled);
        assert!(
            !outcome2.extracted_dir.is_empty(),
            "re-run extraction must unpack the archive"
        );
        let expected_dir = outcome2.extracted_dir.clone();

        let dec2 =
            engine.finalize_post_extract_step(&id, reg.run_id, &reg.cancel_token, &mut outcome2);
        assert!(matches!(dec2, PostExtractDecision::Completed(ref f) if f == "late_pw.zip"));
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().status,
            DownloadStatus::Completed
        );
        assert_eq!(
            engine.downloads.read().get(&id).unwrap().extracted_dir,
            expected_dir
        );
        let db_row = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == id)
            .unwrap();
        assert_eq!(db_row.status, DownloadStatus::Completed);
        assert_eq!(db_row.extracted_dir, expected_dir);
        drop(guard);

        // 2. Directory containing a top-level archive with `auto_extract = false` also sets
        //    `skipped_disabled = true` and yields `RunExtract` once `auto_extract` becomes `true`.
        let pack_dir = save_dir.join("dir_release");
        fs::create_dir_all(&pack_dir).unwrap();
        fs::write(pack_dir.join("inner.zip"), make_zip("a.txt", b"ok")).unwrap();
        let mut dir_item = DownloadItem::new(
            "magnet:?xt=urn:btih:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            "dir_release".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        dir_item.status = DownloadStatus::Downloading;
        dir_item.auto_extract = false;
        let dir_id = dir_item.id.clone();
        engine.db.upsert_download(&dir_item, true).unwrap();
        engine.downloads.write().insert(dir_id.clone(), dir_item);
        let dir_reg = engine.register_worker_task(&dir_id);
        let dir_guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            dir_id.clone(),
            dir_reg.run_id,
            dir_reg.exit_guard,
        );
        let mut dir_outcome = engine
            .maybe_extract_completed(&dir_id, dir_reg.run_id, &pack_dir, &dir_reg.cancel_token)
            .await
            .unwrap();
        assert!(dir_outcome.skipped_disabled);
        engine
            .downloads
            .write()
            .get_mut(&dir_id)
            .unwrap()
            .auto_extract = true;
        assert!(matches!(
            engine.finalize_post_extract_step(
                &dir_id,
                dir_reg.run_id,
                &dir_reg.cancel_token,
                &mut dir_outcome
            ),
            PostExtractDecision::RunExtract
        ));
        drop(dir_guard);

        // 3. Non-archive file with `auto_extract = false` keeps `skipped_disabled = false`, and
        //    even an archive whose `auto_extract` remains `false` commits `Completed` directly.
        let bin_path = save_dir.join("plain.bin");
        fs::write(&bin_path, b"not-an-archive").unwrap();
        let mut bin_item = DownloadItem::new(
            "https://example.com/plain.bin".into(),
            "plain.bin".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        bin_item.status = DownloadStatus::Downloading;
        bin_item.auto_extract = false;
        let bin_id = bin_item.id.clone();
        engine.db.upsert_download(&bin_item, true).unwrap();
        engine.downloads.write().insert(bin_id.clone(), bin_item);
        let bin_reg = engine.register_worker_task(&bin_id);
        let bin_guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            bin_id.clone(),
            bin_reg.run_id,
            bin_reg.exit_guard,
        );
        let bin_outcome = engine
            .maybe_extract_completed(&bin_id, bin_reg.run_id, &bin_path, &bin_reg.cancel_token)
            .await
            .unwrap();
        assert!(!bin_outcome.skipped_disabled);
        drop(bin_guard);

        let stayed_off_zip = save_dir.join("stay_off.zip");
        fs::write(&stayed_off_zip, make_zip("b.txt", b"ok")).unwrap();
        let mut off_item = DownloadItem::new(
            "https://example.com/stay_off.zip".into(),
            "stay_off.zip".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        off_item.status = DownloadStatus::Downloading;
        off_item.auto_extract = false;
        let off_id = off_item.id.clone();
        engine.db.upsert_download(&off_item, true).unwrap();
        engine.downloads.write().insert(off_id.clone(), off_item);
        let off_reg = engine.register_worker_task(&off_id);
        let off_guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            off_id.clone(),
            off_reg.run_id,
            off_reg.exit_guard,
        );
        let mut off_outcome = engine
            .maybe_extract_completed(
                &off_id,
                off_reg.run_id,
                &stayed_off_zip,
                &off_reg.cancel_token,
            )
            .await
            .unwrap();
        assert!(off_outcome.skipped_disabled);
        assert!(matches!(
            engine.finalize_post_extract_step(
                &off_id,
                off_reg.run_id,
                &off_reg.cancel_token,
                &mut off_outcome
            ),
            PostExtractDecision::Completed(ref f) if f == "stay_off.zip"
        ));
        drop(off_guard);

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn set_archive_password_propagates_auto_extract_to_unfinished_multipart_siblings() {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());
        engine
            .update_settings(|s| {
                s.download_dir = save_dir.to_string_lossy().into_owned();
                s.auto_extract = false;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();

        // Case 1: part1.rar is already Completed (want_extract_now == true), part2.rar is still
        // Downloading with auto_extract == false, plus an unrelated archive in the same folder.
        fs::write(save_dir.join("pack.part1.rar"), b"Rar!\x1a\x07\x00dummy1").unwrap();
        let mut p1 = DownloadItem::new(
            "https://example.com/pack.part1.rar".into(),
            "pack.part1.rar".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        p1.status = DownloadStatus::Completed;
        p1.auto_extract = false;
        let id1 = p1.id.clone();

        let mut p2 = DownloadItem::new(
            "https://example.com/pack.part2.rar".into(),
            "pack.part2.rar".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        p2.status = DownloadStatus::Downloading;
        p2.auto_extract = false;
        let id2 = p2.id.clone();

        let mut unrelated = DownloadItem::new(
            "https://example.com/other.part2.rar".into(),
            "other.part2.rar".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        unrelated.status = DownloadStatus::Downloading;
        unrelated.auto_extract = false;
        let id_other = unrelated.id.clone();

        for it in [&p1, &p2, &unrelated] {
            engine.db.upsert_download(it, true).unwrap();
            engine.downloads.write().insert(it.id.clone(), it.clone());
        }

        let res1 = engine.set_archive_password(&id1, "secret_pw", false).await;
        assert!(res1.ok);
        assert!(
            !res1.extracting,
            "cannot launch extraction while part2.rar is still Downloading"
        );
        assert!(
            engine.downloads.read().get(&id2).unwrap().auto_extract,
            "part2.rar must have auto_extract propagated to true in memory"
        );
        assert!(
            !engine.downloads.read().get(&id_other).unwrap().auto_extract,
            "unrelated split set must NOT have auto_extract modified"
        );
        let db_rows = engine.db.load_downloads().unwrap();
        assert!(
            db_rows.iter().find(|d| d.id == id2).unwrap().auto_extract,
            "part2.rar must have auto_extract persisted to true in SQLite"
        );
        assert!(
            !db_rows
                .iter()
                .find(|d| d.id == id_other)
                .unwrap()
                .auto_extract,
            "unrelated split set must remain auto_extract == false in SQLite"
        );

        // Case 2: part1.rar is still Downloading (!want_extract_now) and part2.rar is Queued
        let mut s1 = DownloadItem::new(
            "https://example.com/set2.part1.rar".into(),
            "set2.part1.rar".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        s1.status = DownloadStatus::Downloading;
        s1.auto_extract = false;
        let sid1 = s1.id.clone();

        let mut s2 = DownloadItem::new(
            "https://example.com/set2.part2.rar".into(),
            "set2.part2.rar".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        s2.status = DownloadStatus::Queued;
        s2.auto_extract = false;
        let sid2 = s2.id.clone();

        for it in [&s1, &s2] {
            engine.db.upsert_download(it, true).unwrap();
            engine.downloads.write().insert(it.id.clone(), it.clone());
        }

        let res2 = engine
            .set_archive_password(&sid1, "secret_pw_2", false)
            .await;
        assert!(res2.ok);
        assert!(!res2.extracting);
        assert!(engine.downloads.read().get(&sid1).unwrap().auto_extract);
        assert!(
            engine.downloads.read().get(&sid2).unwrap().auto_extract,
            "queued sibling volume must also receive auto_extract = true in memory"
        );
        let db_rows2 = engine.db.load_downloads().unwrap();
        assert!(db_rows2.iter().find(|d| d.id == sid1).unwrap().auto_extract);
        assert!(
            db_rows2.iter().find(|d| d.id == sid2).unwrap().auto_extract,
            "queued sibling volume must also receive auto_extract = true in SQLite"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn run_auto_extract_targets_clears_sibling_flags_on_graceful_shutdown_after_extract() {
        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();

        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());

        let mut v1 = DownloadItem::new(
            "https://example.com/bundle.part1.rar".into(),
            "bundle.part1.rar".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        v1.status = DownloadStatus::Completed;
        v1.error = "Download saved, but extraction failed: waiting".into();
        let id1 = v1.id.clone();

        let mut v2 = DownloadItem::new(
            "https://example.com/bundle.part2.rar".into(),
            "bundle.part2.rar".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        v2.status = DownloadStatus::Extracting;
        let id2 = v2.id.clone();

        for it in [&v1, &v2] {
            engine.db.upsert_download(it, true).unwrap();
            engine.downloads.write().insert(it.id.clone(), it.clone());
        }

        let reg = engine.register_worker_task(&id2);
        let guard =
            ActiveTaskGuard::worker(Arc::clone(&engine), id2.clone(), reg.run_id, reg.exit_guard);

        let extracted_path = save_dir.join("bundle").to_string_lossy().into_owned();

        // 1. Non-shutdown cancel (cancel_token=true, shutting_down=false) must NOT clear siblings.
        reg.cancel_token.store(true, Ordering::Release);
        let mut outcome_cancel = ExtractOutcome::empty(Arc::clone(&engine.coord));
        outcome_cancel.extracted_dir = extracted_path.clone();
        outcome_cancel.split_base_for_siblings = Some((save_dir.clone(), "bundle".into()));
        engine
            .run_auto_extract_targets(&id2, reg.run_id, &mut outcome_cancel, &reg.cancel_token)
            .await
            .unwrap();
        assert!(
            engine
                .downloads
                .read()
                .get(&id1)
                .unwrap()
                .extracted_dir
                .is_empty(),
            "non-shutdown cancel must skip clear_sibling_archive_flags"
        );

        // 2. Graceful shutdown (shutting_down=true, cancel_token=true) with current worker MUST
        //    clear sibling extraction warnings and stamp extracted_dir in memory & SQLite!
        engine.shutting_down.store(true, Ordering::Release);
        let mut outcome_sd = ExtractOutcome::empty(Arc::clone(&engine.coord));
        outcome_sd.extracted_dir = extracted_path.clone();
        outcome_sd.split_base_for_siblings = Some((save_dir.clone(), "bundle".into()));
        engine
            .run_auto_extract_targets(&id2, reg.run_id, &mut outcome_sd, &reg.cancel_token)
            .await
            .unwrap();
        {
            let map = engine.downloads.read();
            let sib = map.get(&id1).unwrap();
            assert_eq!(sib.extracted_dir, extracted_path);
            assert!(sib.error.is_empty());
        }
        let db_sib = engine
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == id1)
            .unwrap();
        assert_eq!(db_sib.extracted_dir, extracted_path);
        assert!(db_sib.error.is_empty());

        drop(guard);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn delete_archive_after_extract_handles_single_multipart_failure_and_disabled() {
        use std::io::{Cursor, Write};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let make_plain_zip = |inner_name: &str, data: &[u8]| -> Vec<u8> {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
                zw.start_file(inner_name, opts).unwrap();
                zw.write_all(data).unwrap();
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };

        let make_enc_zip = |inner_name: &str, data: &[u8], pw: &str| -> Vec<u8> {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored)
                    .with_aes_encryption(zip::AesMode::Aes256, pw);
                zw.start_file(inner_name, opts).unwrap();
                zw.write_all(data).unwrap();
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };

        let dir = tempdir().unwrap();
        let save_dir = dir.path().join("downloads");
        fs::create_dir_all(&save_dir).unwrap();
        let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
        engine.set_runtime_handle(tokio::runtime::Handle::current());

        // 1. Disabled (`delete_archive_after_extract = false`): single-file ZIP is preserved.
        engine
            .update_settings(|s| {
                s.download_dir = save_dir.to_string_lossy().into_owned();
                s.auto_extract = true;
                s.delete_archive_after_extract = false;
                s.notifications = false;
            })
            .unwrap();
        let keep_zip = save_dir.join("keep_me.zip");
        fs::write(&keep_zip, make_plain_zip("keep.txt", b"keep-bytes")).unwrap();
        let mut keep_item = DownloadItem::new(
            "https://example.com/keep_me.zip".into(),
            "keep_me.zip".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        keep_item.status = DownloadStatus::Downloading;
        keep_item.auto_extract = true;
        let keep_id = keep_item.id.clone();
        engine.db.upsert_download(&keep_item, true).unwrap();
        engine.downloads.write().insert(keep_id.clone(), keep_item);
        let reg_k = engine.register_worker_task(&keep_id);
        let guard_k = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            keep_id.clone(),
            reg_k.run_id,
            reg_k.exit_guard,
        );
        let out_k = engine
            .maybe_extract_completed(&keep_id, reg_k.run_id, &keep_zip, &reg_k.cancel_token)
            .await
            .unwrap();
        assert!(!out_k.extracted_dir.is_empty());
        assert!(Path::new(&out_k.extracted_dir).join("keep.txt").is_file());
        assert!(
            keep_zip.exists(),
            "source archive MUST be preserved when delete_archive_after_extract == false"
        );
        drop(guard_k);

        // 2. Enabled (`delete_archive_after_extract = true`): single-file ZIP is deleted after success.
        engine
            .update_settings(|s| {
                s.delete_archive_after_extract = true;
            })
            .unwrap();
        let del_zip = save_dir.join("delete_me.zip");
        fs::write(&del_zip, make_plain_zip("gone.txt", b"deleted-source")).unwrap();
        let mut del_item = DownloadItem::new(
            "https://example.com/delete_me.zip".into(),
            "delete_me.zip".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        del_item.status = DownloadStatus::Downloading;
        del_item.auto_extract = true;
        let del_id = del_item.id.clone();
        engine.db.upsert_download(&del_item, true).unwrap();
        engine.downloads.write().insert(del_id.clone(), del_item);
        let reg_d = engine.register_worker_task(&del_id);
        let guard_d = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            del_id.clone(),
            reg_d.run_id,
            reg_d.exit_guard,
        );
        let out_d = engine
            .maybe_extract_completed(&del_id, reg_d.run_id, &del_zip, &reg_d.cancel_token)
            .await
            .unwrap();
        assert!(!out_d.extracted_dir.is_empty());
        assert!(Path::new(&out_d.extracted_dir).join("gone.txt").is_file());
        assert!(
            !del_zip.exists(),
            "source single-file archive MUST be deleted when delete_archive_after_extract == true"
        );
        drop(guard_d);

        // 3. Enabled: multi-part `.001` + `.002` split ZIP -> ALL sibling volumes deleted after success!
        let split_bytes = make_plain_zip("split.txt", &vec![b'M'; 4096]);
        let mid = split_bytes.len() / 2;
        let p001 = save_dir.join("multi_del.zip.001");
        let p002 = save_dir.join("multi_del.zip.002");
        fs::write(&p001, &split_bytes[..mid]).unwrap();
        fs::write(&p002, &split_bytes[mid..]).unwrap();

        let mut m1 = DownloadItem::new(
            "https://example.com/multi_del.zip.001".into(),
            "multi_del.zip.001".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        m1.status = DownloadStatus::Completed;
        m1.auto_extract = true;
        let m1_id = m1.id.clone();
        let mut m2 = DownloadItem::new(
            "https://example.com/multi_del.zip.002".into(),
            "multi_del.zip.002".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        m2.status = DownloadStatus::Downloading;
        m2.auto_extract = true;
        let m2_id = m2.id.clone();
        engine.db.upsert_download(&m1, true).unwrap();
        engine.db.upsert_download(&m2, true).unwrap();
        {
            let mut map = engine.downloads.write();
            map.insert(m1_id.clone(), m1);
            map.insert(m2_id.clone(), m2);
        }
        engine.coord.lock().set_downloaded_ready(&m1_id, true);
        let reg_m = engine.register_worker_task(&m2_id);
        let guard_m = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            m2_id.clone(),
            reg_m.run_id,
            reg_m.exit_guard,
        );
        let out_m = engine
            .maybe_extract_completed(&m2_id, reg_m.run_id, &p002, &reg_m.cancel_token)
            .await
            .unwrap();
        assert!(!out_m.extracted_dir.is_empty());
        assert!(Path::new(&out_m.extracted_dir).join("split.txt").is_file());
        assert!(
            !p001.exists(),
            ".001 volume must be deleted after verified extraction"
        );
        assert!(
            !p002.exists(),
            ".002 volume must be deleted after verified extraction"
        );
        drop(guard_m);

        // 4. Multi-part `.part1.rar` + `.part2.rar` sibling cleanup (enabled vs disabled)
        let rar1 = save_dir.join("game.part1.rar");
        let rar2 = save_dir.join("game.part2.rar");
        let rar_out = save_dir.join("game");
        fs::create_dir_all(&rar_out).unwrap();
        fs::write(&rar1, b"part1").unwrap();
        fs::write(&rar2, b"part2").unwrap();
        engine
            .update_settings(|s| {
                s.delete_archive_after_extract = false;
            })
            .unwrap();
        engine.delete_extracted_source_archives(&save_dir, &[(rar1.clone(), rar_out.clone())]);
        assert!(
            rar1.exists() && rar2.exists(),
            ".partN.rar preserved when disabled"
        );

        engine
            .update_settings(|s| {
                s.delete_archive_after_extract = true;
            })
            .unwrap();
        engine.delete_extracted_source_archives(&save_dir, &[(rar1.clone(), rar_out.clone())]);
        assert!(
            !rar1.exists() && !rar2.exists(),
            "all .partN.rar sibling volumes deleted when enabled"
        );
        assert!(
            rar_out.is_dir(),
            "extracted output directory must remain intact"
        );

        // 5. Failed extraction (encrypted ZIP with no password) MUST NOT delete source archive!
        let enc_zip = save_dir.join("locked_keep.zip");
        fs::write(
            &enc_zip,
            make_enc_zip("secret.txt", b"top-secret", "hunter2"),
        )
        .unwrap();
        let mut enc_item = DownloadItem::new(
            "https://example.com/locked_keep.zip".into(),
            "locked_keep.zip".into(),
            save_dir.to_string_lossy().into_owned(),
        );
        enc_item.status = DownloadStatus::Downloading;
        enc_item.auto_extract = true;
        let enc_id = enc_item.id.clone();
        engine.db.upsert_download(&enc_item, true).unwrap();
        engine.downloads.write().insert(enc_id.clone(), enc_item);
        let reg_e = engine.register_worker_task(&enc_id);
        let guard_e = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            enc_id.clone(),
            reg_e.run_id,
            reg_e.exit_guard,
        );
        let mut out_e = engine
            .maybe_extract_completed(&enc_id, reg_e.run_id, &enc_zip, &reg_e.cancel_token)
            .await
            .unwrap();
        assert!(out_e.password_failed);
        assert!(out_e.extracted_dir.is_empty());
        assert!(
            enc_zip.exists(),
            "failed/wrong-password extraction MUST NEVER delete source archive!"
        );
        let _ = engine.finalize_post_extract_step(
            &enc_id,
            reg_e.run_id,
            &reg_e.cancel_token,
            &mut out_e,
        );
        drop(guard_e);

        // 6. Now supply the right password via `set_archive_password` -> succeeds AND deletes source!
        let pw_out = engine.set_archive_password(&enc_id, "hunter2", false).await;
        assert!(pw_out.ok && pw_out.extracting);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if !enc_zip.exists()
                && engine.downloads.read().get(&enc_id).is_some_and(|d| {
                    d.status == DownloadStatus::Completed && !d.extracted_dir.is_empty()
                })
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            !enc_zip.exists(),
            "verified manual password extraction must delete source archive when enabled"
        );
        let extracted_enc = engine
            .downloads
            .read()
            .get(&enc_id)
            .unwrap()
            .extracted_dir
            .clone();
        assert!(Path::new(&extracted_enc).join("secret.txt").is_file());

        // 7. Case-sensitive Linux check: extracting `archive.zip` with unrelated `Archive.zip`
        //    (both single-file AND split WinZip `archive.zip` + `archive.z01`) MUST NOT delete `Archive.zip`!
        #[cfg(target_os = "linux")]
        {
            let lower_zip = save_dir.join("archive.zip");
            let upper_zip = save_dir.join("Archive.zip");
            let ext_lower = save_dir.join("archive_out");
            fs::create_dir_all(&ext_lower).unwrap();
            fs::write(&lower_zip, b"lower").unwrap();
            fs::write(&upper_zip, b"upper-unrelated").unwrap();

            engine.delete_extracted_source_archives(
                &save_dir,
                &[(lower_zip.clone(), ext_lower.clone())],
            );
            assert!(!lower_zip.exists(), "extracted archive.zip must be deleted");
            assert!(
                upper_zip.exists(),
                "unrelated case-variant Archive.zip MUST NOT be deleted!"
            );

            // Also verify multi-part WinZip (`splitcase.zip` + `splitcase.z01`) ignores duplicate vol1 `Splitcase.zip`
            let sp_lower = save_dir.join("splitcase.zip");
            let sp_z01 = save_dir.join("splitcase.z01");
            let sp_upper = save_dir.join("Splitcase.zip");
            let sp_ext = save_dir.join("splitcase_out");
            fs::create_dir_all(&sp_ext).unwrap();
            fs::write(&sp_lower, b"v1").unwrap();
            fs::write(&sp_z01, b"v2").unwrap();
            fs::write(&sp_upper, b"unrelated-v1").unwrap();

            engine
                .delete_extracted_source_archives(&save_dir, &[(sp_lower.clone(), sp_ext.clone())]);
            assert!(
                !sp_lower.exists() && !sp_z01.exists(),
                "real multipart volumes splitcase.zip + splitcase.z01 must be deleted"
            );
            assert!(
                sp_upper.exists(),
                "duplicate volume 1 Splitcase.zip with different exact filename MUST NOT be deleted"
            );
        }

        engine.shutdown().await;
    }
}
