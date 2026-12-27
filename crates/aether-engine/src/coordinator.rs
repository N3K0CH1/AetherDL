// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Single-lock runtime coordination state for [`crate::AetherEngine`].
//!
//! Consolidates 17 previously separate `Arc<Mutex<...>>` per-download and global runtime maps
//! (`workers`, `pause_tokens`, `pause_notifiers`, `cancel_notifiers`, `worker_run_ids`,
//! `io_owner_run_ids`, `active_tasks`, `downloaded_ready_ids`, `browser_stream_ids`,
//! `download_stream_guids`, `stop_seed_flags`, `extracting_sets`, `item_passwords`,
//! `set_passwords`, `last_progress_at`, `torrent_gid_engines`, `active_torrent_infohashes`)
//! into one cohesive [`CoordinatorState`] behind a single mutex.
//!
//! # Lock Ordering Invariant
//! Whenever both locks are needed, callers MUST acquire `AetherEngine::downloads` BEFORE
//! `AetherEngine::coord` (`downloads -> coord`). Methods on [`CoordinatorState`] perform
//! strictly in-memory operations and NEVER touch `downloads`, `settings`, `db`, or network I/O.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use aether_net::CancelToken;
use aether_resolvers::TorrentEngineKind;
use tokio::sync::Notify;

use crate::manager::{ActiveTaskHandle, ExitGuard, ExitSignal, WorkerRegistration};

/// Atomic bundle of cooperative cancellation/pause handles for an active worker or browser stream.
pub(crate) struct ActiveWorkerTokens {
    pub run_id: u64,
    pub cancel_token: CancelToken,
    pub pause_token: CancelToken,
    pub cancel_notify: Arc<Notify>,
    pub pause_notify: Arc<Notify>,
    pub last_progress_at: Instant,
}

/// Cohesive per-download runtime state stored inside [`CoordinatorState::downloads`].
///
/// Entries are automatically pruned from `CoordinatorState::downloads` whenever
/// [`DownloadRuntime::is_empty`] becomes true so long-running sessions never accumulate tombstones.
#[derive(Default)]
pub(crate) struct DownloadRuntime {
    pub worker: Option<ActiveWorkerTokens>,
    pub io_owner_run_id: Option<u64>,
    pub active_tasks: Vec<ActiveTaskHandle>,
    pub downloaded_ready: bool,
    pub stream_guid: Option<String>,
    pub stop_seed: bool,
    pub stop_seed_notify: Option<Arc<Notify>>,
    pub item_password: Option<String>,
}

impl DownloadRuntime {
    pub(crate) fn is_empty(&self) -> bool {
        self.worker.is_none()
            && self.io_owner_run_id.is_none()
            && self.active_tasks.is_empty()
            && !self.downloaded_ready
            && self.stream_guid.is_none()
            && !self.stop_seed
            && self.stop_seed_notify.is_none()
            && self.item_password.is_none()
    }
}

/// Authoritative runtime coordinator state protected by a single mutex on [`crate::AetherEngine`].
#[derive(Default)]
pub(crate) struct CoordinatorState {
    downloads: HashMap<String, DownloadRuntime>,
    /// Bidirectional reverse index `browser_stream_guid -> download_id` kept atomically in sync
    /// with `DownloadRuntime::stream_guid`.
    stream_to_download: HashMap<String, String>,
    /// Multi-part archive extraction barrier keys (guarded by `ExtractingSetGuard`).
    pub(crate) extracting_sets: HashSet<String>,
    /// Transient per-set archive passwords keyed by `"{canon_dir}::{base_key}"`.
    pub(crate) set_passwords: HashMap<String, String>,
    /// BitTorrent backend kind owning each active `torrent_gid`.
    pub(crate) torrent_gid_engines: HashMap<String, TorrentEngineKind>,
    /// Atomic infohash reservations (`infohash_lower -> download_id`) guarded by `TorrentInfohashGuard`.
    pub(crate) active_torrent_infohashes: HashMap<String, String>,
}

impl CoordinatorState {
    pub(crate) fn with_ready_ids(ready_ids: HashSet<String>) -> Self {
        let mut state = Self::default();
        for id in ready_ids {
            state.set_downloaded_ready(&id, true);
        }
        state
    }

    fn prune_if_empty(&mut self, id: &str) {
        if self.downloads.get(id).is_some_and(DownloadRuntime::is_empty) {
            self.downloads.remove(id);
        }
    }

    // ── Worker & Active-Task Lifecycle ───────────────────────────────────────

    pub(crate) fn register_worker_task(&mut self, id: &str, run_id: u64) -> WorkerRegistration {
        let pause_token = Arc::new(AtomicBool::new(false));
        let cancel_token = Arc::new(AtomicBool::new(false));
        let pause_notify = Arc::new(Notify::new());
        let cancel_notify = Arc::new(Notify::new());
        let (exit_guard, exit_signal) = ExitSignal::pair();

        let entry = self.downloads.entry(id.to_string()).or_default();
        entry.active_tasks.retain(|t| !t.exit.is_done());
        let mut prior_exits = Vec::with_capacity(entry.active_tasks.len());
        for existing in &entry.active_tasks {
            existing.pause_token.store(true, Ordering::Release);
            existing.pause_notify.notify_waiters();
            prior_exits.push(existing.exit.clone());
        }
        entry.active_tasks.push(ActiveTaskHandle {
            run_id,
            cancel_token: Arc::clone(&cancel_token),
            pause_token: Arc::clone(&pause_token),
            pause_notify: Arc::clone(&pause_notify),
            cancel_notify: Arc::clone(&cancel_notify),
            exit: exit_signal,
        });
        entry.worker = Some(ActiveWorkerTokens {
            run_id,
            cancel_token: Arc::clone(&cancel_token),
            pause_token: Arc::clone(&pause_token),
            cancel_notify: Arc::clone(&cancel_notify),
            pause_notify: Arc::clone(&pause_notify),
            last_progress_at: Instant::now(),
        });

        WorkerRegistration {
            run_id,
            pause_token,
            cancel_token,
            pause_notify,
            cancel_notify,
            exit_guard,
            prior_exits,
        }
    }

    pub(crate) fn register_auxiliary_task(
        &mut self,
        id: &str,
        run_id: u64,
    ) -> (CancelToken, CancelToken, Arc<Notify>, ExitGuard) {
        let pause_token = Arc::new(AtomicBool::new(false));
        let cancel_token = Arc::new(AtomicBool::new(false));
        let pause_notify = Arc::new(Notify::new());
        let cancel_notify = Arc::new(Notify::new());
        let (exit_guard, exit_signal) = ExitSignal::pair();

        let entry = self.downloads.entry(id.to_string()).or_default();
        entry.active_tasks.retain(|t| !t.exit.is_done());
        entry.active_tasks.push(ActiveTaskHandle {
            run_id,
            cancel_token: Arc::clone(&cancel_token),
            pause_token: Arc::clone(&pause_token),
            pause_notify,
            cancel_notify: Arc::clone(&cancel_notify),
            exit: exit_signal,
        });

        (pause_token, cancel_token, cancel_notify, exit_guard)
    }

    pub(crate) fn register_browser_stream_tokens(
        &mut self,
        id: &str,
        run_id: u64,
    ) -> (CancelToken, CancelToken) {
        let pause_token = Arc::new(AtomicBool::new(false));
        let cancel_token = Arc::new(AtomicBool::new(false));
        let pause_notify = Arc::new(Notify::new());
        let cancel_notify = Arc::new(Notify::new());

        let entry = self.downloads.entry(id.to_string()).or_default();
        entry.worker = Some(ActiveWorkerTokens {
            run_id,
            cancel_token: Arc::clone(&cancel_token),
            pause_token: Arc::clone(&pause_token),
            cancel_notify,
            pause_notify,
            last_progress_at: Instant::now(),
        });

        (pause_token, cancel_token)
    }

    pub(crate) fn unregister_active_task(&mut self, id: &str, run_id: u64) {
        if let Some(entry) = self.downloads.get_mut(id) {
            entry
                .active_tasks
                .retain(|t| t.run_id != run_id && !t.exit.is_done());
        }
        self.prune_if_empty(id);
    }

    pub(crate) fn cancel_all_tasks_for(&mut self, id: &str) -> Vec<ExitSignal> {
        let exits = if let Some(entry) = self.downloads.get_mut(id) {
            entry.stop_seed = false;
            if let Some(n) = entry.stop_seed_notify.take() {
                n.notify_waiters();
            }
            if let Some(w) = entry.worker.take() {
                w.cancel_token.store(true, Ordering::Release);
                w.cancel_notify.notify_waiters();
                w.pause_token.store(true, Ordering::Release);
                w.pause_notify.notify_waiters();
            }
            entry.active_tasks.retain(|h| !h.exit.is_done());
            let mut exits = Vec::with_capacity(entry.active_tasks.len());
            for handle in &entry.active_tasks {
                handle.cancel_token.store(true, Ordering::Release);
                handle.pause_token.store(true, Ordering::Release);
                handle.cancel_notify.notify_waiters();
                handle.pause_notify.notify_waiters();
                exits.push(handle.exit.clone());
            }
            exits
        } else {
            Vec::new()
        };
        self.prune_if_empty(id);
        exits
    }

    /// Atomically signal pause on active worker & tasks for `id`, detach any linked browser
    /// stream GUIDs, and immediately clear worker tokens for headless browser-stream (`webkit`)
    /// items that have no live `ActiveTaskHandle` guard. Returns detached stream GUIDs.
    pub(crate) fn pause_download(&mut self, id: &str, is_webkit: bool) -> Vec<String> {
        if let Some(entry) = self.downloads.get_mut(id) {
            entry.stop_seed = false;
            if let Some(ref w) = entry.worker {
                w.pause_token.store(true, Ordering::Release);
                w.pause_notify.notify_waiters();
            }
            for handle in &entry.active_tasks {
                handle.pause_token.store(true, Ordering::Release);
                handle.pause_notify.notify_waiters();
            }
        }
        let cancelled_guids = self.detach_browser_stream_guids_for(id);
        let detached_stream = !cancelled_guids.is_empty();
        let has_live_active_task = self.has_live_active_task(id);
        if (detached_stream || is_webkit) && !has_live_active_task {
            if let Some(entry) = self.downloads.get_mut(id)
                && let Some(w) = entry.worker.take()
            {
                w.pause_token.store(true, Ordering::Release);
                w.pause_notify.notify_waiters();
            }
            self.prune_if_empty(id);
        }
        cancelled_guids
    }

    /// Signal pause + cancel on every live worker and tracked task across the engine during
    /// shutdown, returning all non-completed task exit barriers.
    pub(crate) fn signal_shutdown_all(&self) -> Vec<ExitSignal> {
        let mut exits = Vec::new();
        for entry in self.downloads.values() {
            if let Some(ref w) = entry.worker {
                w.pause_token.store(true, Ordering::Release);
                w.pause_notify.notify_waiters();
                w.cancel_token.store(true, Ordering::Release);
                w.cancel_notify.notify_waiters();
            }
            for handle in &entry.active_tasks {
                handle.pause_token.store(true, Ordering::Release);
                handle.cancel_token.store(true, Ordering::Release);
                handle.pause_notify.notify_waiters();
                handle.cancel_notify.notify_waiters();
                if !handle.exit.is_done() {
                    exits.push(handle.exit.clone());
                }
            }
        }
        exits
    }

    pub(crate) fn is_current_worker(&self, id: &str, run_id: u64) -> bool {
        self.downloads
            .get(id)
            .and_then(|e| e.worker.as_ref())
            .is_some_and(|w| w.run_id == run_id)
    }

    pub(crate) fn current_worker_run_id(&self, id: &str) -> Option<u64> {
        self.downloads
            .get(id)
            .and_then(|e| e.worker.as_ref())
            .map(|w| w.run_id)
    }

    pub(crate) fn has_worker(&self, id: &str) -> bool {
        self.downloads
            .get(id)
            .is_some_and(|e| e.worker.is_some())
    }

    pub(crate) fn active_worker_count(&self) -> usize {
        self.downloads
            .values()
            .filter(|e| e.worker.is_some())
            .count()
    }

    pub(crate) fn has_live_active_task(&self, id: &str) -> bool {
        self.downloads
            .get(id)
            .is_some_and(|e| e.active_tasks.iter().any(|t| !t.exit.is_done()))
    }

    pub(crate) fn is_transfer_running(&self, id: &str) -> bool {
        self.downloads
            .get(id)
            .is_some_and(|e| e.worker.is_some() || e.active_tasks.iter().any(|t| !t.exit.is_done()))
    }

    #[cfg(test)]
    pub(crate) fn is_any_active_task_registered(&self) -> bool {
        self.downloads
            .values()
            .any(|e| !e.active_tasks.is_empty())
    }

    pub(crate) fn worker_cancel_notify(&self, id: &str) -> Option<Arc<Notify>> {
        self.downloads
            .get(id)
            .and_then(|e| e.worker.as_ref())
            .map(|w| Arc::clone(&w.cancel_notify))
    }

    pub(crate) fn is_worker_cancelled(&self, id: &str) -> bool {
        self.downloads
            .get(id)
            .and_then(|e| e.worker.as_ref())
            .is_some_and(|w| w.cancel_token.load(Ordering::Acquire))
    }

    pub(crate) fn is_worker_paused(&self, id: &str) -> bool {
        self.downloads
            .get(id)
            .and_then(|e| e.worker.as_ref())
            .is_some_and(|w| w.pause_token.load(Ordering::Acquire))
    }

    pub(crate) fn is_worker_cancelled_or_paused(&self, id: &str) -> bool {
        self.downloads
            .get(id)
            .and_then(|e| e.worker.as_ref())
            .is_some_and(|w| {
                w.cancel_token.load(Ordering::Acquire) || w.pause_token.load(Ordering::Acquire)
            })
    }

    pub(crate) fn touch_progress(&mut self, id: &str, at: Instant) {
        if let Some(w) = self.downloads.get_mut(id).and_then(|e| e.worker.as_mut()) {
            w.last_progress_at = at;
        }
    }

    pub(crate) fn last_progress_at(&self, id: &str) -> Option<Instant> {
        self.downloads
            .get(id)
            .and_then(|e| e.worker.as_ref())
            .map(|w| w.last_progress_at)
    }

    pub(crate) fn claim_io_owner(&mut self, id: &str, run_id: u64) {
        self.downloads
            .entry(id.to_string())
            .or_default()
            .io_owner_run_id = Some(run_id);
    }

    pub(crate) fn is_io_owner(&self, id: &str, run_id: u64) -> bool {
        self.downloads
            .get(id)
            .and_then(|e| e.io_owner_run_id)
            == Some(run_id)
    }

    pub(crate) fn release_io_owner(&mut self, id: &str, run_id: u64) {
        if let Some(entry) = self.downloads.get_mut(id)
            && entry.io_owner_run_id == Some(run_id)
        {
            entry.io_owner_run_id = None;
        }
        self.prune_if_empty(id);
    }

    pub(crate) fn cleanup_worker_tokens(&mut self, id: &str, run_id: u64) {
        if let Some(entry) = self.downloads.get_mut(id)
            && entry.worker.as_ref().is_some_and(|w| w.run_id == run_id)
        {
            entry.worker = None;
        }
        self.prune_if_empty(id);
    }

    /// Reclaim worker `run_id` ownership on an existing worker slot during graceful shutdown so
    /// a finishing transfer commits cleanly while any superseded successor exits as a no-op.
    pub(crate) fn reclaim_worker_run_id(&mut self, id: &str, run_id: u64) {
        if let Some(w) = self.downloads.get_mut(id).and_then(|e| e.worker.as_mut()) {
            w.run_id = run_id;
        }
    }

    /// Atomically reclaim worker `run_id` + cancel handles when a finishing transfer wins the
    /// `.aetherpart -> final_path` promotion race and transitions into `Extracting`.
    pub(crate) fn reclaim_worker_for_extract(
        &mut self,
        id: &str,
        run_id: u64,
        cancel_token: CancelToken,
        cancel_notify: Option<Arc<Notify>>,
    ) {
        let entry = self.downloads.entry(id.to_string()).or_default();
        if let Some(w) = entry.worker.as_mut() {
            w.run_id = run_id;
            w.cancel_token = cancel_token;
            if let Some(cn) = cancel_notify {
                w.cancel_notify = cn;
            }
        } else {
            entry.worker = Some(ActiveWorkerTokens {
                run_id,
                cancel_token,
                pause_token: Arc::new(AtomicBool::new(false)),
                cancel_notify: cancel_notify.unwrap_or_else(|| Arc::new(Notify::new())),
                pause_notify: Arc::new(Notify::new()),
                last_progress_at: Instant::now(),
            });
        }
    }

    // ── Browser Stream Bijection (`stream_to_download` <-> `stream_guid`) ────

    pub(crate) fn bind_browser_stream(&mut self, guid: String, download_id: String) {
        // Evict any prior download previously pointing to `guid`
        if let Some(prev_dl) = self.stream_to_download.insert(guid.clone(), download_id.clone())
            && prev_dl != download_id
        {
            if let Some(prev_entry) = self.downloads.get_mut(&prev_dl)
                && prev_entry.stream_guid.as_deref() == Some(guid.as_str())
            {
                prev_entry.stream_guid = None;
            }
            self.prune_if_empty(&prev_dl);
        }
        // Evict any prior guid previously pointing to `download_id`
        let entry = self.downloads.entry(download_id).or_default();
        if let Some(prev_guid) = entry.stream_guid.replace(guid)
            && entry.stream_guid.as_deref() != Some(prev_guid.as_str())
        {
            self.stream_to_download.remove(&prev_guid);
        }
    }

    pub(crate) fn browser_stream_download_id(&self, guid: &str) -> Option<String> {
        self.stream_to_download.get(guid).cloned()
    }

    pub(crate) fn unbind_browser_stream_by_guid(&mut self, guid: &str) -> Option<String> {
        let dl_id = self.stream_to_download.remove(guid)?;
        if let Some(entry) = self.downloads.get_mut(&dl_id)
            && entry.stream_guid.as_deref() == Some(guid)
        {
            entry.stream_guid = None;
        }
        self.prune_if_empty(&dl_id);
        Some(dl_id)
    }

    pub(crate) fn detach_browser_stream_guids_for(&mut self, download_id: &str) -> Vec<String> {
        let mut guids = Vec::new();
        if let Some(entry) = self.downloads.get_mut(download_id)
            && let Some(g) = entry.stream_guid.take()
        {
            self.stream_to_download.remove(&g);
            guids.push(g);
        }
        // Defensive sweep in case a stale secondary entry ever pointed to `download_id`
        self.stream_to_download.retain(|g, dl| {
            if dl == download_id {
                if !guids.contains(g) {
                    guids.push(g.clone());
                }
                false
            } else {
                true
            }
        });
        self.prune_if_empty(download_id);
        guids
    }

    pub(crate) fn drain_all_browser_streams(&mut self) -> Vec<(String, String)> {
        let drained: Vec<(String, String)> = self.stream_to_download.drain().collect();
        let mut touched_dls = Vec::with_capacity(drained.len());
        for (_, dl_id) in &drained {
            if let Some(entry) = self.downloads.get_mut(dl_id) {
                entry.stream_guid = None;
            }
            touched_dls.push(dl_id.clone());
        }
        for dl_id in touched_dls {
            self.prune_if_empty(&dl_id);
        }
        drained
    }

    // ── Ready, Stop-Seed, Passwords & Metadata Cleanup ───────────────────────

    pub(crate) fn set_downloaded_ready(&mut self, id: &str, ready: bool) {
        if ready {
            self.downloads
                .entry(id.to_string())
                .or_default()
                .downloaded_ready = true;
        } else if let Some(entry) = self.downloads.get_mut(id) {
            entry.downloaded_ready = false;
            self.prune_if_empty(id);
        }
    }

    pub(crate) fn is_downloaded_ready(&self, id: &str) -> bool {
        self.downloads
            .get(id)
            .is_some_and(|e| e.downloaded_ready)
    }

    pub(crate) fn stop_seed_notify_for(&mut self, id: &str) -> Arc<Notify> {
        let entry = self.downloads.entry(id.to_string()).or_default();
        Arc::clone(
            entry
                .stop_seed_notify
                .get_or_insert_with(|| Arc::new(Notify::new())),
        )
    }

    pub(crate) fn set_stop_seed(&mut self, id: &str, stop: bool) {
        if stop {
            let entry = self.downloads.entry(id.to_string()).or_default();
            entry.stop_seed = true;
            if let Some(ref notify) = entry.stop_seed_notify {
                notify.notify_waiters();
            }
        } else if let Some(entry) = self.downloads.get_mut(id) {
            entry.stop_seed = false;
            self.prune_if_empty(id);
        }
    }

    pub(crate) fn take_stop_seed(&mut self, id: &str) -> bool {
        let was = if let Some(entry) = self.downloads.get_mut(id) {
            std::mem::replace(&mut entry.stop_seed, false)
        } else {
            false
        };
        if was {
            self.prune_if_empty(id);
        }
        was
    }

    pub(crate) fn clear_stop_seed_notify_if_ptr_eq(&mut self, id: &str, notify: &Arc<Notify>) {
        if let Some(entry) = self.downloads.get_mut(id)
            && entry
                .stop_seed_notify
                .as_ref()
                .is_some_and(|n| Arc::ptr_eq(n, notify))
        {
            entry.stop_seed_notify = None;
        }
        self.prune_if_empty(id);
    }

    pub(crate) fn has_stop_seed(&self, id: &str) -> bool {
        self.downloads.get(id).is_some_and(|e| e.stop_seed)
    }

    pub(crate) fn set_item_password(&mut self, id: &str, pw: String) {
        self.downloads
            .entry(id.to_string())
            .or_default()
            .item_password = Some(pw);
    }

    pub(crate) fn item_password(&self, id: &str) -> Option<String> {
        self.downloads
            .get(id)
            .and_then(|e| e.item_password.clone())
    }

    pub(crate) fn clear_item_password(&mut self, id: &str) {
        if let Some(entry) = self.downloads.get_mut(id) {
            entry.item_password = None;
        }
        self.prune_if_empty(id);
    }

    /// Clear `stop_seed`, `stop_seed_notify`, `item_password`, and `downloaded_ready` for `id`
    /// (used by `remove_download` and `clear_completed`), pruning the slot if empty.
    pub(crate) fn clear_download_metadata(&mut self, id: &str) {
        if let Some(entry) = self.downloads.get_mut(id) {
            entry.stop_seed = false;
            if let Some(n) = entry.stop_seed_notify.take() {
                n.notify_waiters();
            }
            entry.item_password = None;
            entry.downloaded_ready = false;
        }
        self.prune_if_empty(id);
    }

    // ── Torrent Infohash Reservation ─────────────────────────────────────────

    /// Atomically reserve `infohash_lower` for `download_id`. Returns `false` if already owned by
    /// a different download.
    pub(crate) fn reserve_torrent_infohash(
        &mut self,
        infohash_lower: String,
        download_id: &str,
    ) -> bool {
        if let Some(owner) = self.active_torrent_infohashes.get(&infohash_lower)
            && owner != download_id
        {
            return false;
        }
        self.active_torrent_infohashes
            .insert(infohash_lower, download_id.to_string());
        true
    }

    pub(crate) fn release_torrent_infohash(&mut self, infohash_lower: &str, download_id: &str) {
        if self
            .active_torrent_infohashes
            .get(infohash_lower)
            .map(String::as_str)
            == Some(download_id)
        {
            self.active_torrent_infohashes.remove(infohash_lower);
        }
    }

    // ── Test Inspection Helpers ──────────────────────────────────────────────

    #[cfg(test)]
    pub(crate) fn active_task_count(&self, id: &str) -> usize {
        self.downloads
            .get(id)
            .map_or(0, |e| e.active_tasks.len())
    }

    #[cfg(test)]
    pub(crate) fn has_other_active_tasks(&self, exclude_id: &str) -> bool {
        self.downloads
            .iter()
            .any(|(k, e)| k != exclude_id && !e.active_tasks.is_empty())
    }

    #[cfg(test)]
    pub(crate) fn has_browser_stream(&self, guid: &str) -> bool {
        self.stream_to_download.contains_key(guid)
    }

    #[cfg(test)]
    pub(crate) fn download_stream_guid(&self, download_id: &str) -> Option<&str> {
        self.downloads
            .get(download_id)
            .and_then(|e| e.stream_guid.as_deref())
    }

    #[cfg(test)]
    pub(crate) fn has_any_browser_stream(&self) -> bool {
        !self.stream_to_download.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn has_any_stop_seed(&self) -> bool {
        self.downloads.values().any(|e| e.stop_seed)
    }

    #[cfg(test)]
    pub(crate) fn has_any_item_password(&self) -> bool {
        self.downloads.values().any(|e| e.item_password.is_some())
    }

    #[cfg(test)]
    pub(crate) fn has_any_downloaded_ready(&self) -> bool {
        self.downloads.values().any(|e| e.downloaded_ready)
    }

    #[cfg(test)]
    pub(crate) fn tracked_download_slots(&self) -> usize {
        self.downloads.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coordinator_state_maintains_bijection_atomic_tokens_and_prunes_empty_slots() {
        let mut c = CoordinatorState::default();

        // 1. Worker registration + re-registration pauses prior handle atomically
        let reg1 = c.register_worker_task("dl-1", 1);
        assert!(c.is_current_worker("dl-1", 1));
        assert_eq!(c.active_worker_count(), 1);
        assert_eq!(c.active_task_count("dl-1"), 1);
        assert!(c.last_progress_at("dl-1").is_some());

        let reg2 = c.register_worker_task("dl-1", 2);
        assert!(reg1.pause_token.load(Ordering::Acquire));
        assert_eq!(reg2.prior_exits.len(), 1);
        assert!(c.is_current_worker("dl-1", 2));
        assert!(!c.is_current_worker("dl-1", 1));

        // Stale cleanup for run 1 MUST NOT remove run 2's tokens
        c.cleanup_worker_tokens("dl-1", 1);
        assert!(c.is_current_worker("dl-1", 2));

        // 2. Browser stream bijection enforces 1-to-1 consistency on rebind and detach
        c.bind_browser_stream("g-1".into(), "dl-1".into());
        assert_eq!(c.browser_stream_download_id("g-1").as_deref(), Some("dl-1"));
        assert_eq!(c.download_stream_guid("dl-1"), Some("g-1"));

        c.bind_browser_stream("g-2".into(), "dl-1".into());
        assert!(!c.has_browser_stream("g-1"));
        assert_eq!(c.browser_stream_download_id("g-2").as_deref(), Some("dl-1"));
        assert_eq!(c.download_stream_guid("dl-1"), Some("g-2"));

        let detached = c.detach_browser_stream_guids_for("dl-1");
        assert_eq!(detached, vec!["g-2".to_string()]);
        assert!(!c.has_any_browser_stream());
        assert!(c.download_stream_guid("dl-1").is_none());

        // 3. Cancel + unregister + drop guards prune slot back to 0 (no tombstones)
        let exits = c.cancel_all_tasks_for("dl-1");
        assert_eq!(exits.len(), 2);
        assert!(reg2.cancel_token.load(Ordering::Acquire));
        drop(reg1.exit_guard);
        drop(reg2.exit_guard);
        c.unregister_active_task("dl-1", 1);
        c.unregister_active_task("dl-1", 2);
        assert_eq!(c.tracked_download_slots(), 0);

        // 4. Infohash reservation rejects competing download, releases cleanly by owner only
        assert!(c.reserve_torrent_infohash("abcd".into(), "dl-a"));
        assert!(!c.reserve_torrent_infohash("abcd".into(), "dl-b"));
        c.release_torrent_infohash("abcd", "dl-b");
        assert!(c.active_torrent_infohashes.contains_key("abcd"));
        c.release_torrent_infohash("abcd", "dl-a");
        assert!(!c.active_torrent_infohashes.contains_key("abcd"));
    }
}
