// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

//! Thread-safe parallel multi-chunk coordinator with `in_flight_end`-guarded out-of-lock
//! `pwrite_all`, peer work-yielding, Priority 1 stall rescue, Priority 2 ETA-aware
//! proportional straggler bisection, and Priority 3 cold-start 50/50 splitting.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aether_core::fs_io::{is_enospc, pwrite_all};
use aether_core::models::ChunkState;
use parking_lot::{Condvar, Mutex};
use tokio::sync::Notify;

use crate::limiter::SpeedMeter;
use crate::{NetError, NetResult, DYNAMIC_SPLIT_MIN_BYTES, MAX_TOTAL_CHUNKS};

struct PoolInner {
    chunks: Vec<ChunkState>,
    claimed: HashMap<usize, usize>,
    alive_workers: HashSet<usize>,
    in_flight_end: HashMap<usize, u64>,
    chunk_claimed_ts: HashMap<usize, Instant>,
    last_byte_ts: HashMap<usize, Instant>,
    worker_speed: HashMap<usize, f64>,
    pending_queue: VecDeque<usize>,
    min_split_bytes: u64,
    max_total_chunks: usize,
    min_stall_secs: f64,
    dynamic_split_closed: bool,
    dynamic_split_active: bool,
}

/// Result returned atomically by [`ChunkPoolCoordinator::try_register_dynamic_split`].
#[derive(Debug, Clone)]
pub struct DynamicSplitPlan {
    pub snapshot: Vec<ChunkState>,
    pub middle_ids: Vec<usize>,
    pub tail_id: usize,
}

/// Thread-safe coordinator for parallel multi-chunk HTTP and MEGA downloads.
///
/// Guarantees zero byte gaps or overlaps during concurrent straggler bisection
/// by tracking `in_flight_end` around every out-of-lock `pwrite_all`.
pub struct ChunkPoolCoordinator {
    inner: Mutex<PoolInner>,
    cond: Condvar,
    notify: Notify,
    bisect_version: AtomicU64,
}

impl ChunkPoolCoordinator {
    pub fn new(
        chunks: Vec<ChunkState>,
        initial_workers: impl IntoIterator<Item = usize>,
        pending_chunks: impl IntoIterator<Item = usize>,
    ) -> Self {
        Self::with_limits(
            chunks,
            initial_workers,
            pending_chunks,
            DYNAMIC_SPLIT_MIN_BYTES,
            MAX_TOTAL_CHUNKS,
        )
    }

    pub fn with_limits(
        chunks: Vec<ChunkState>,
        initial_workers: impl IntoIterator<Item = usize>,
        pending_chunks: impl IntoIterator<Item = usize>,
        min_split_bytes: u64,
        max_total_chunks: usize,
    ) -> Self {
        let now = Instant::now();
        let init_list: Vec<usize> = initial_workers.into_iter().collect();
        let mut alive_workers = HashSet::with_capacity(init_list.len());
        let mut claimed = HashMap::with_capacity(init_list.len());
        let mut chunk_claimed_ts = HashMap::with_capacity(init_list.len());
        for w_id in init_list {
            alive_workers.insert(w_id);
            claimed.insert(w_id, w_id);
            chunk_claimed_ts.insert(w_id, now);
        }
        Self {
            inner: Mutex::new(PoolInner {
                chunks,
                claimed,
                alive_workers,
                in_flight_end: HashMap::new(),
                chunk_claimed_ts,
                last_byte_ts: HashMap::new(),
                worker_speed: HashMap::new(),
                pending_queue: pending_chunks.into_iter().collect(),
                min_split_bytes: min_split_bytes.max(2),
                max_total_chunks: max_total_chunks.clamp(1, MAX_TOTAL_CHUNKS),
                min_stall_secs: 2.0,
                dynamic_split_closed: false,
                dynamic_split_active: false,
            }),
            cond: Condvar::new(),
            notify: Notify::new(),
            bisect_version: AtomicU64::new(0),
        }
    }

    /// Lock-free monotonic version counter bumped whenever any chunk's `end` changes.
    #[inline]
    pub fn bisect_version(&self) -> u64 {
        self.bisect_version.load(Ordering::Acquire)
    }

    /// Wake all parked sync/async workers.
    pub fn notify_all(&self) {
        self.cond.notify_all();
        self.notify.notify_waiters();
    }

    /// Configure custom minimum stall duration (default 2.0s; clamped >= 2.0s in production,
    /// overridable via `set_stall_threshold_for_test` in tests).
    pub fn set_min_stall_secs(&self, secs: f64) {
        self.inner.lock().min_stall_secs = secs.max(2.0);
    }

    #[cfg(test)]
    pub(crate) fn set_stall_threshold_for_test(&self, secs: f64) {
        self.inner.lock().min_stall_secs = secs.max(0.01);
    }

    /// Inspect current chunk `(start, end, current)`.
    pub fn chunk_bounds(&self, chunk_idx: usize) -> Option<(u64, u64, u64)> {
        let g = self.inner.lock();
        g.chunks
            .get(chunk_idx)
            .map(|c| (c.start, c.end, c.current))
    }

    /// Return current `end` inclusive bound of `chunk_idx`.
    pub fn chunk_end(&self, chunk_idx: usize) -> u64 {
        self.inner
            .lock()
            .chunks
            .get(chunk_idx)
            .map(|c| c.end)
            .unwrap_or(0)
    }

    /// Return remaining unread byte budget for `chunk_idx` given `pos + wbuf.len()`.
    pub fn remaining_bytes_for(&self, chunk_idx: usize, buffered_offset: u64) -> u64 {
        let g = self.inner.lock();
        let Some(c) = g.chunks.get(chunk_idx) else {
            return 0;
        };
        if buffered_offset > c.end {
            0
        } else {
            (c.end - buffered_offset).saturating_add(1)
        }
    }

    /// Snapshot all chunks for persistence / UI telemetry.
    pub fn snapshot_chunks(&self) -> Vec<ChunkState> {
        self.inner.lock().chunks.clone()
    }

    /// Total downloaded bytes across all chunks.
    pub fn total_downloaded(&self) -> u64 {
        self.inner
            .lock()
            .chunks
            .iter()
            .map(ChunkState::downloaded_bytes)
            .sum()
    }

    pub fn chunk_count(&self) -> usize {
        self.inner.lock().chunks.len()
    }

    /// Count only incomplete/active chunks (`current <= end`), ignoring already completed chunks.
    pub fn incomplete_chunk_count(&self) -> usize {
        self.inner
            .lock()
            .chunks
            .iter()
            .filter(|c| c.current <= c.end)
            .count()
    }

    pub fn alive_worker_count(&self) -> usize {
        self.inner.lock().alive_workers.len()
    }

    pub fn has_other_alive_workers(&self, worker_id: usize) -> bool {
        let g = self.inner.lock();
        g.alive_workers.iter().any(|&w| w != worker_id)
    }

    /// Atomically check that Conn 0 has not exited and its effective cursor is strictly before
    /// `last_start - min_margin_bytes`, then register dynamically split chunks + worker claims
    /// under a single `inner.lock()` (eliminating Mode B Stream-First split TOCTOU).
    pub fn try_register_dynamic_split(
        &self,
        last_start: u64,
        total_bytes: u64,
        max_chunks: usize,
        min_margin_bytes: u64,
    ) -> Option<DynamicSplitPlan> {
        let now = Instant::now();
        let mut g = self.inner.lock();
        if g.dynamic_split_closed || g.dynamic_split_active || g.chunks.is_empty() {
            return None;
        }
        let pos0 = g.chunks[0]
            .current
            .max(g.in_flight_end.get(&0).copied().unwrap_or(0));
        if total_bytes == 0 || last_start >= total_bytes || pos0 >= last_start.saturating_sub(min_margin_bytes) {
            return None;
        }

        let rem_front = last_start - pos0;
        let min_front = if total_bytes < 4 * 1024 * 1024 {
            131_072
        } else {
            512 * 1024
        };
        let max_front = max_chunks.saturating_sub(1).max(1) as u64;
        let n_front = (rem_front / min_front).clamp(1, max_front) as usize;
        let step_f = rem_front / n_front as u64;
        let split_0_end = if n_front == 1 {
            last_start - 1
        } else {
            pos0 + step_f - 1
        };
        if split_0_end < pos0 || split_0_end >= last_start {
            return None;
        }

        g.chunks[0].end = split_0_end;

        let mut appended = Vec::new();
        let mut pairs = Vec::new();
        let mut middle_ids = Vec::new();
        let mut cursor = split_0_end + 1;
        for m_idx in 1..n_front {
            let m_end = if m_idx == n_front - 1 {
                last_start - 1
            } else {
                cursor + step_f - 1
            };
            appended.push(ChunkState {
                id: m_idx as u32,
                start: cursor,
                end: m_end,
                current: cursor,
            });
            pairs.push((m_idx, m_idx));
            middle_ids.push(m_idx);
            cursor = m_end + 1;
        }
        let tail_id = 1 + appended.len();
        appended.push(ChunkState {
            id: tail_id as u32,
            start: last_start,
            end: total_bytes - 1,
            current: last_start,
        });
        pairs.push((tail_id, tail_id));

        g.chunks.extend(appended);
        for &(wid, cid) in &pairs {
            g.alive_workers.insert(wid);
            g.claimed.insert(wid, cid);
            g.chunk_claimed_ts.entry(cid).or_insert(now);
        }
        g.dynamic_split_active = true;
        self.bisect_version.fetch_add(1, Ordering::Release);
        let snapshot = g.chunks.clone();
        drop(g);
        self.notify_all();
        Some(DynamicSplitPlan {
            snapshot,
            middle_ids,
            tail_id,
        })
    }

    /// Atomically mark chunk 0 closed against future Mode B dynamic splits under `inner.lock()`,
    /// returning whether a dynamic split was already registered before Conn 0 exited.
    pub fn close_chunk0_dynamic_split(&self) -> bool {
        let mut g = self.inner.lock();
        g.dynamic_split_closed = true;
        g.dynamic_split_active
    }

    /// Return true if a Mode B dynamic split has been registered.
    pub fn is_dynamic_split_active(&self) -> bool {
        self.inner.lock().dynamic_split_active
    }

    /// Return `max(chunks[chunk_idx].current, in_flight_end[chunk_idx])` safely.
    pub fn effective_cursor(&self, chunk_idx: usize) -> u64 {
        let g = self.inner.lock();
        let cur = g.chunks.get(chunk_idx).map(|c| c.current).unwrap_or(0);
        let inf = g.in_flight_end.get(&chunk_idx).copied().unwrap_or(0);
        cur.max(inf)
    }

    /// Push an unstarted chunk back into `pending_queue` (e.g. if spawning a worker failed).
    pub fn enqueue_pending(&self, chunk_idx: usize) {
        let mut g = self.inner.lock();
        g.pending_queue.push_back(chunk_idx);
        drop(g);
        self.notify_all();
    }

    /// Write `wbuf` at `pos` out-of-lock while guarding `in_flight_end[chunk_idx]` against
    /// concurrent bisection so an active `pwrite_all` can NEVER overshoot `chunk.end` or
    /// create a 1-byte gap/overlap.
    ///
    /// Returns `(new_pos, current_end, chunk_finished)`.
    pub fn flush_coalesced_buffer<F>(
        &self,
        file: &File,
        chunk_idx: usize,
        pos: u64,
        wbuf: &mut Vec<u8>,
        meter: Option<&Mutex<SpeedMeter>>,
        mut on_written: Option<F>,
    ) -> NetResult<(u64, u64, bool)>
    where
        F: FnMut(u64, &[u8]),
    {
        if wbuf.is_empty() {
            let g = self.inner.lock();
            let cur_end = g.chunks[chunk_idx].end;
            return Ok((pos, cur_end, pos > cur_end));
        }

        let n_write = {
            let mut g = self.inner.lock();
            let cur_end = g.chunks[chunk_idx].end;
            if pos > cur_end {
                wbuf.clear();
                return Ok((pos, cur_end, true));
            }
            let rem_now = (cur_end - pos).saturating_add(1);
            let n = (wbuf.len() as u64).min(rem_now) as usize;
            if n == 0 {
                wbuf.clear();
                return Ok((pos, cur_end, true));
            }
            g.in_flight_end.insert(chunk_idx, pos + n as u64);
            n
        };

        // Perform the actual disk pwrite completely OUT OF LOCK!
        let write_res = pwrite_all(file, pos, &wbuf[..n_write]);
        if let Err(io_err) = write_res {
            {
                let mut g = self.inner.lock();
                g.in_flight_end.remove(&chunk_idx);
            }
            wbuf.clear();
            if is_enospc(&io_err) {
                return Err(NetError::InsufficientDiskSpace(
                    "Disk became full while writing download — free up space and retry.".into(),
                ));
            }
            return Err(NetError::Other(format!("Disk write error: {io_err}")));
        }

        if let Some(ref mut cb) = on_written {
            let head_len = n_write.min(8192);
            cb(pos, &wbuf[..head_len]);
        }
        wbuf.clear();

        let new_pos = pos + n_write as u64;
        let now = Instant::now();
        let cur_end = {
            let mut g = self.inner.lock();
            g.chunks[chunk_idx].current = new_pos;
            g.in_flight_end.remove(&chunk_idx);
            if let Some(prev_ts) = g.last_byte_ts.insert(chunk_idx, now) {
                let dt = now.saturating_duration_since(prev_ts).as_secs_f64();
                if dt >= 0.005 {
                    let inst = n_write as f64 / dt;
                    let entry = g.worker_speed.entry(chunk_idx).or_insert(0.0);
                    *entry = if *entry <= 0.0 {
                        inst
                    } else {
                        0.35 * inst + 0.65 * (*entry)
                    };
                }
            }
            g.chunks[chunk_idx].end
        };

        if let Some(m) = meter {
            m.lock().record_at(n_write as u64, now);
        }

        Ok((new_pos, cur_end, new_pos > cur_end))
    }

    /// Async counterpart of [`Self::flush_coalesced_buffer`] that offloads `pwrite_all` onto
    /// Tokio's blocking pool with zero extra buffer allocation (moving `wbuf` in and returning
    /// its preserved capacity back to the caller), while maintaining `in_flight_end` across
    /// the blocking write so concurrent bisection can never overlap or create a gap.
    pub async fn flush_coalesced_buffer_async<F>(
        self: &Arc<Self>,
        file: &Arc<File>,
        chunk_idx: usize,
        pos: u64,
        wbuf: &mut Vec<u8>,
        meter: Option<&Mutex<SpeedMeter>>,
        mut on_written: Option<F>,
    ) -> NetResult<(u64, u64, bool)>
    where
        F: FnMut(u64, &[u8]),
    {
        if wbuf.is_empty() {
            let g = self.inner.lock();
            let cur_end = g.chunks[chunk_idx].end;
            return Ok((pos, cur_end, pos > cur_end));
        }

        let n_write = {
            let mut g = self.inner.lock();
            let cur_end = g.chunks[chunk_idx].end;
            if pos > cur_end {
                wbuf.clear();
                return Ok((pos, cur_end, true));
            }
            let rem_now = (cur_end - pos).saturating_add(1);
            let n = (wbuf.len() as u64).min(rem_now) as usize;
            if n == 0 {
                wbuf.clear();
                return Ok((pos, cur_end, true));
            }
            g.in_flight_end.insert(chunk_idx, pos + n as u64);
            n
        };

        let owned_buf = std::mem::take(wbuf);
        let file_clone = Arc::clone(file);
        let coord_clone = Arc::clone(self);

        let join_res = tokio::task::spawn_blocking(move || {
            let write_res = pwrite_all(&file_clone, pos, &owned_buf[..n_write]);
            match write_res {
                Ok(()) => {
                    let new_pos = pos + n_write as u64;
                    let now = Instant::now();
                    let cur_end = {
                        let mut g = coord_clone.inner.lock();
                        g.chunks[chunk_idx].current = new_pos;
                        g.in_flight_end.remove(&chunk_idx);
                        if let Some(prev_ts) = g.last_byte_ts.insert(chunk_idx, now) {
                            let dt = now.saturating_duration_since(prev_ts).as_secs_f64();
                            if dt >= 0.005 {
                                let inst = n_write as f64 / dt;
                                let entry = g.worker_speed.entry(chunk_idx).or_insert(0.0);
                                *entry = if *entry <= 0.0 {
                                    inst
                                } else {
                                    0.35 * inst + 0.65 * (*entry)
                                };
                            }
                        }
                        g.chunks[chunk_idx].end
                    };
                    Ok((owned_buf, new_pos, cur_end, now))
                }
                Err(io_err) => {
                    {
                        let mut g = coord_clone.inner.lock();
                        g.in_flight_end.remove(&chunk_idx);
                    }
                    Err((owned_buf, io_err))
                }
            }
        })
        .await;

        match join_res {
            Ok(Ok((mut returned_buf, new_pos, cur_end, now))) => {
                if let Some(ref mut cb) = on_written {
                    let head_len = n_write.min(8192);
                    cb(pos, &returned_buf[..head_len]);
                }
                returned_buf.clear();
                *wbuf = returned_buf;
                if let Some(m) = meter {
                    m.lock().record_at(n_write as u64, now);
                }
                Ok((new_pos, cur_end, new_pos > cur_end))
            }
            Ok(Err((mut returned_buf, io_err))) => {
                returned_buf.clear();
                *wbuf = returned_buf;
                if is_enospc(&io_err) {
                    return Err(NetError::InsufficientDiskSpace(
                        "Disk became full while writing download — free up space and retry.".into(),
                    ));
                }
                Err(NetError::Other(format!("Disk write error: {io_err}")))
            }
            Err(je) => {
                self.inner.lock().in_flight_end.remove(&chunk_idx);
                Err(NetError::Other(format!(
                    "Disk write worker join error: {je}"
                )))
            }
        }
    }

    /// Manually record chunk speed/timestamp telemetry (primarily for tests & custom pipelines).
    pub fn record_telemetry(&self, chunk_idx: usize, speed_bps: f64, last_byte_at: Instant) {
        let mut g = self.inner.lock();
        g.worker_speed.insert(chunk_idx, speed_bps);
        g.last_byte_ts.insert(chunk_idx, last_byte_at);
    }

    /// Manually backdate a chunk's claim timestamp (primarily for stall-rescue tests).
    #[cfg(test)]
    pub(crate) fn set_claimed_ts_for_test(&self, chunk_idx: usize, ts: Instant) {
        self.inner.lock().chunk_claimed_ts.insert(chunk_idx, ts);
    }

    /// Manually insert an `in_flight_end` watermark (for concurrency invariant tests).
    #[cfg(test)]
    pub(crate) fn set_in_flight_for_test(&self, chunk_idx: usize, end_pos: u64) {
        self.inner.lock().in_flight_end.insert(chunk_idx, end_pos);
    }

    /// Attempt to bisect an active/remaining chunk following the 3-tier priority policy:
    /// - **Priority 1 (Stall rescue)**: stalled >= 2.0s post-first-byte or >= 4.0s pre-first-byte,
    ///   remaining >= 64 KiB -> steal 75% leaving `>= 32 KiB` (clamped <= `rem / 2`).
    /// - **Priority 2 (ETA-aware proportional split)**: skip hot sockets with ETA < 0.5s; allow
    ///   dripping sockets (< 25% median speed & ETA > 1.5s) down to 256 KiB; split proportionally
    ///   clamped to `[max(64 KiB, rem / 8), rem / 2]`.
    /// - **Priority 3 (Cold-start fallback)**: largest remaining chunk >= `min_split_bytes` (1 MiB)
    ///   split 50/50.
    pub fn try_bisect(&self) -> Option<usize> {
        let mut g = self.inner.lock();
        let res = Self::bisect_largest_locked(&mut g, Instant::now());
        if res.is_some() {
            self.bisect_version.fetch_add(1, Ordering::Release);
        }
        res
    }

    /// Bisect the largest active chunk and immediately register the newly created chunk ID
    /// as an alive worker claiming itself (used for parallel resume pre-bisection).
    pub fn try_bisect_and_claim_worker(&self) -> Option<usize> {
        let now = Instant::now();
        let mut g = self.inner.lock();
        let new_id = Self::bisect_largest_locked(&mut g, now)?;
        self.bisect_version.fetch_add(1, Ordering::Release);
        g.alive_workers.insert(new_id);
        g.claimed.insert(new_id, new_id);
        g.chunk_claimed_ts.insert(new_id, now);
        Some(new_id)
    }

    fn bisect_largest_locked(g: &mut PoolInner, now: Instant) -> Option<usize> {
        if g.chunks.len() >= g.max_total_chunks {
            return None;
        }

        let eff_cur_of = |g: &PoolInner, idx: usize| -> u64 {
            let ch = &g.chunks[idx];
            ch.current
                .max(g.in_flight_end.get(&idx).copied().unwrap_or(0))
        };

        let mut observed_speeds: Vec<f64> = g
            .worker_speed
            .values()
            .copied()
            .filter(|&sp| sp > 0.0)
            .collect();
        observed_speeds.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let ref_sp = if observed_speeds.is_empty() {
            0.0
        } else {
            observed_speeds[observed_speeds.len() / 2]
        };
        let has_speed_telemetry = !observed_speeds.is_empty();

        // Priority 1: Stall rescue (post-first-byte >= min_stall_secs OR pre-first-byte >= 2*min_stall_secs)
        let eff_stall_s = g.min_stall_secs;
        let pre_first_stall_s = (eff_stall_s * 2.0).max(if eff_stall_s >= 2.0 { 4.0 } else { eff_stall_s * 2.0 });
        let pending_set: HashSet<usize> = g.pending_queue.iter().copied().collect();
        let active_claimed: HashSet<usize> = g.claimed.values().copied().collect();
        let stalled_min = (64 * 1024u64).min(g.min_split_bytes.max(2));

        let mut stalled_idx: Option<usize> = None;
        let mut stalled_rem: u64 = 0;

        for idx in 0..g.chunks.len() {
            if pending_set.contains(&idx) || !active_claimed.contains(&idx) {
                continue;
            }
            let cur = eff_cur_of(g, idx);
            let end = g.chunks[idx].end;
            if cur > end {
                continue;
            }
            let rem = (end - cur).saturating_add(1);
            if rem < stalled_min {
                continue;
            }
            let last_ts = g.last_byte_ts.get(&idx).copied();
            let claimed_ts = g.chunk_claimed_ts.get(&idx).copied();
            let is_stalled = match (last_ts, claimed_ts) {
                (Some(lt), _) => now.saturating_duration_since(lt).as_secs_f64() >= eff_stall_s,
                (None, Some(ct)) => {
                    now.saturating_duration_since(ct).as_secs_f64() >= pre_first_stall_s
                }
                (None, None) => false,
            };
            if is_stalled && rem > stalled_rem {
                stalled_rem = rem;
                stalled_idx = Some(idx);
            }
        }

        if let Some(v_idx) = stalled_idx {
            let cur = eff_cur_of(g, v_idx);
            let old_end = g.chunks[v_idx].end;
            let rem = (old_end - cur).saturating_add(1);
            // Steal 75% in one shot, leaving at least 32 KiB (bounded by rem/2) for the stalled victim.
            let victim_share = (rem / 4).max(32 * 1024).min(rem / 2).max(1);
            let mid = cur.saturating_add(victim_share);
            if mid > cur && mid <= old_end {
                g.chunks[v_idx].end = mid - 1;
                let new_id = g.chunks.len();
                g.chunks.push(ChunkState {
                    id: new_id as u32,
                    start: mid,
                    end: old_end,
                    current: mid,
                });
                return Some(new_id);
            }
        }

        // Priority 2: ETA-aware proportional split when speed telemetry is available
        if has_speed_telemetry {
            let drip_min = (256 * 1024u64).min(g.min_split_bytes.max(2));
            let mut best_idx: Option<usize> = None;
            let mut best_eta = 0.0f64;
            let mut best_sp = 0.0f64;

            for idx in 0..g.chunks.len() {
                if pending_set.contains(&idx) || !active_claimed.contains(&idx) {
                    continue;
                }
                let cur = eff_cur_of(g, idx);
                let end = g.chunks[idx].end;
                if cur > end {
                    continue;
                }
                let rem = (end - cur).saturating_add(1);
                if rem < drip_min {
                    continue;
                }
                let sp = g.worker_speed.get(&idx).copied().unwrap_or(0.0);
                let is_dripping =
                    ref_sp > 0.0 && sp > 0.0 && sp < (0.25 * ref_sp) && (rem as f64 / sp) > 1.5;
                if rem < g.min_split_bytes && !is_dripping {
                    continue;
                }
                let eff_sp = if sp > 0.0 { sp } else { ref_sp };
                let eta = rem as f64 / eff_sp.max(1.0);
                // Do not split a hot socket finishing in < 0.5s
                if sp > 0.0 && observed_speeds.len() >= 2 && eta < 0.5 && !is_dripping {
                    continue;
                }
                if eta > best_eta {
                    best_eta = eta;
                    best_idx = Some(idx);
                    best_sp = sp;
                }
            }

            if let Some(v_idx) = best_idx {
                let cur = eff_cur_of(g, v_idx);
                let old_end = g.chunks[v_idx].end;
                let rem = (old_end - cur).saturating_add(1);
                let victim_share = if best_sp > 0.0 && ref_sp > best_sp * 1.5 {
                    let prop = (rem as f64 * best_sp / (best_sp + ref_sp)) as u64;
                    let floor = (64 * 1024u64).max(rem / 8);
                    prop.max(floor).min(rem / 2).max(1)
                } else {
                    (rem / 2).max(1)
                };
                let mid = cur.saturating_add(victim_share);
                if mid > cur && mid <= old_end {
                    g.chunks[v_idx].end = mid - 1;
                    let new_id = g.chunks.len();
                    g.chunks.push(ChunkState {
                        id: new_id as u32,
                        start: mid,
                        end: old_end,
                        current: mid,
                    });
                    return Some(new_id);
                }
            }
            return None;
        }

        // Priority 3: Cold-start 50/50 split on largest remaining chunk >= min_split_bytes (1 MiB)
        let mut best_idx: Option<usize> = None;
        let mut best_rem: u64 = 0;
        for idx in 0..g.chunks.len() {
            if pending_set.contains(&idx) || !active_claimed.contains(&idx) {
                continue;
            }
            let cur = eff_cur_of(g, idx);
            let end = g.chunks[idx].end;
            if cur > end {
                continue;
            }
            let rem = (end - cur).saturating_add(1);
            if rem > best_rem {
                best_rem = rem;
                best_idx = Some(idx);
            }
        }
        let v_idx = best_idx?;
        if best_rem < g.min_split_bytes || best_rem < 2 {
            return None;
        }
        let cur = eff_cur_of(g, v_idx);
        let old_end = g.chunks[v_idx].end;
        let rem = (old_end - cur).saturating_add(1);
        let mid = cur.saturating_add(rem / 2);
        if mid <= cur || mid > old_end {
            return None;
        }
        g.chunks[v_idx].end = mid - 1;
        let new_id = g.chunks.len();
        g.chunks.push(ChunkState {
            id: new_id as u32,
            start: mid,
            end: old_end,
            current: mid,
        });
        Some(new_id)
    }

    /// Hand `chunk_idx` back to `pending_queue` if at least one peer worker is still alive.
    pub fn yield_chunk_to_peer(&self, worker_id: usize, chunk_idx: usize, allow: bool) -> bool {
        if !allow {
            return false;
        }
        let mut g = self.inner.lock();
        if !g.alive_workers.iter().any(|&w| w != worker_id) {
            return false;
        }
        g.claimed.remove(&worker_id);
        g.last_byte_ts.remove(&chunk_idx);
        g.pending_queue.push_back(chunk_idx);
        g.alive_workers.remove(&worker_id);
        drop(g);
        self.notify_all();
        true
    }

    /// Async work-stealing loop: claims next queued chunk or bisects a straggler, waiting
    /// up to 400ms slices while peers remain active if `can_wait_for_peers` is true.
    ///
    /// Returns `(next_chunk_idx, optional_bisect_snapshot, total_done_if_bisected)`.
    pub async fn claim_next_chunk_async<FS, FB>(
        &self,
        worker_id: usize,
        should_stop: FS,
        can_bisect: FB,
        can_wait_for_peers: bool,
    ) -> (Option<usize>, Option<Vec<ChunkState>>, u64)
    where
        FS: Fn() -> bool,
        FB: Fn() -> bool,
    {
        {
            let mut g = self.inner.lock();
            g.claimed.remove(&worker_id);
        }
        self.notify_all();

        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            {
                let mut g = self.inner.lock();
                if should_stop() {
                    g.alive_workers.remove(&worker_id);
                    drop(g);
                    self.notify_all();
                    return (None, None, 0);
                }
                if let Some(idx) = g.pending_queue.pop_front() {
                    g.claimed.insert(worker_id, idx);
                    g.chunk_claimed_ts.insert(idx, Instant::now());
                    return (Some(idx), None, 0);
                }
                if can_bisect()
                    && let Some(new_idx) = Self::bisect_largest_locked(&mut g, Instant::now()) {
                        self.bisect_version.fetch_add(1, Ordering::Release);
                        g.claimed.insert(worker_id, new_idx);
                        g.chunk_claimed_ts.insert(new_idx, Instant::now());
                        let snap = g.chunks.clone();
                        let done: u64 = snap.iter().map(ChunkState::downloaded_bytes).sum();
                        return (Some(new_idx), Some(snap), done);
                    }
                if !g.claimed.is_empty() && can_wait_for_peers {
                    // Register waiter BEFORE releasing `inner` lock so no concurrent notify_all() is missed!
                    notified.as_mut().enable();
                } else {
                    g.alive_workers.remove(&worker_id);
                    drop(g);
                    self.notify_all();
                    return (None, None, 0);
                }
            }
            let _ = tokio::time::timeout(Duration::from_millis(400), notified).await;
        }
    }

    /// Blocking version of `claim_next_chunk_async` for synchronous worker threads.
    pub fn claim_next_chunk_blocking<FS, FB>(
        &self,
        worker_id: usize,
        should_stop: FS,
        can_bisect: FB,
        can_wait_for_peers: bool,
    ) -> (Option<usize>, Option<Vec<ChunkState>>, u64)
    where
        FS: Fn() -> bool,
        FB: Fn() -> bool,
    {
        let mut g = self.inner.lock();
        g.claimed.remove(&worker_id);
        self.cond.notify_all();
        self.notify.notify_waiters();

        loop {
            if should_stop() {
                g.alive_workers.remove(&worker_id);
                self.cond.notify_all();
                self.notify.notify_waiters();
                return (None, None, 0);
            }
            if let Some(idx) = g.pending_queue.pop_front() {
                g.claimed.insert(worker_id, idx);
                g.chunk_claimed_ts.insert(idx, Instant::now());
                return (Some(idx), None, 0);
            }
            if can_bisect()
                && let Some(new_idx) = Self::bisect_largest_locked(&mut g, Instant::now()) {
                    self.bisect_version.fetch_add(1, Ordering::Release);
                    g.claimed.insert(worker_id, new_idx);
                    g.chunk_claimed_ts.insert(new_idx, Instant::now());
                    let snap = g.chunks.clone();
                    let done: u64 = snap.iter().map(ChunkState::downloaded_bytes).sum();
                    return (Some(new_idx), Some(snap), done);
                }
            if !g.claimed.is_empty() && can_wait_for_peers {
                self.cond.wait_for(&mut g, Duration::from_millis(400));
                continue;
            }
            g.alive_workers.remove(&worker_id);
            self.cond.notify_all();
            self.notify.notify_waiters();
            return (None, None, 0);
        }
    }

    /// Unclaim any chunk held by `worker_id`, mark it exited, and wake waiting peers.
    pub fn release_worker(&self, worker_id: usize) {
        let mut g = self.inner.lock();
        g.claimed.remove(&worker_id);
        g.alive_workers.remove(&worker_id);
        drop(g);
        self.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use tempfile::tempdir;

    #[test]
    fn in_flight_end_prevents_bisection_overlap_or_gap() {
        let chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 4 * 1024 * 1024 - 1,
            current: 0,
        }];
        let coord = ChunkPoolCoordinator::new(chunks, [0], []);
        // Simulate 3 MiB currently in-flight pwrite (current is still 0)
        coord.set_in_flight_for_test(0, 3 * 1024 * 1024);
        let new_id = coord.try_bisect().expect("should bisect remaining 1 MiB");
        assert_eq!(new_id, 1);
        let snap = coord.snapshot_chunks();
        assert_eq!(snap[0].end, 3 * 1024 * 1024 + 512 * 1024 - 1);
        assert_eq!(snap[1].start, 3 * 1024 * 1024 + 512 * 1024);
        assert_eq!(snap[1].end, 4 * 1024 * 1024 - 1);
        // Contiguous with zero overlap and zero gap!
        assert_eq!(snap[0].end + 1, snap[1].start);
        assert!(snap[0].end >= 3 * 1024 * 1024 - 1);
    }

    #[test]
    fn priority1_stall_rescue_steals_75_percent() {
        let chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 400 * 1024 - 1, // 400 KiB (< 1 MiB cold-start threshold, >= 64 KiB stall threshold)
            current: 0,
        }];
        let coord = ChunkPoolCoordinator::new(chunks, [0], []);
        coord.set_stall_threshold_for_test(0.05);
        coord.set_claimed_ts_for_test(0, Instant::now() - Duration::from_secs(5));
        let new_id = coord.try_bisect().expect("stalled chunk must be rescued");
        assert_eq!(new_id, 1);
        let snap = coord.snapshot_chunks();
        // Victim keeps 25% = 100 KiB (>= 32 KiB), stealer takes 75% = 300 KiB
        assert_eq!(snap[0].end + 1, 100 * 1024);
        assert_eq!(snap[1].start, 100 * 1024);
        assert_eq!(snap[1].end, 400 * 1024 - 1);
    }

    #[test]
    fn priority2_skips_hot_socket_and_proportionally_splits_slow_straggler() {
        let chunks = vec![
            // Chunk 0: hot socket finishing in 0.2s (1 MiB left @ 5 MiB/s)
            ChunkState {
                id: 0,
                start: 0,
                end: 1024 * 1024 - 1,
                current: 0,
            },
            // Chunk 1: slow straggler (4 MiB left @ 200 KiB/s -> ETA ~20s)
            ChunkState {
                id: 1,
                start: 1024 * 1024,
                end: 5 * 1024 * 1024 - 1,
                current: 1024 * 1024,
            },
            // Chunk 2: fast peer (finished) providing high median ref_sp
            ChunkState {
                id: 2,
                start: 5 * 1024 * 1024,
                end: 6 * 1024 * 1024 - 1,
                current: 6 * 1024 * 1024,
            },
        ];
        let coord = ChunkPoolCoordinator::new(chunks, [0, 1], []);
        let now = Instant::now();
        coord.record_telemetry(0, 5.0 * 1024.0 * 1024.0, now);
        coord.record_telemetry(1, 200.0 * 1024.0, now);
        coord.record_telemetry(2, 6.0 * 1024.0 * 1024.0, now);

        let new_id = coord.try_bisect().expect("should split slow straggler");
        assert_eq!(new_id, 3);
        let snap = coord.snapshot_chunks();
        // Chunk 0 untouched; Chunk 1 split proportionally (victim gets rem/8 = 512 KiB since slow << ref_sp)
        assert_eq!(snap[0].end, 1024 * 1024 - 1);
        assert_eq!(snap[1].end - snap[1].start + 1, 512 * 1024);
        assert_eq!(snap[3].start, snap[1].end + 1);
        assert_eq!(snap[3].end, 5 * 1024 * 1024 - 1);
    }

    #[test]
    fn flush_coalesced_buffer_respects_end_and_updates_progress() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("part.bin");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&p)
            .unwrap();
        let chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 9,
            current: 0,
        }];
        let coord = ChunkPoolCoordinator::new(chunks, [0], []);
        let mut wbuf = b"0123456789EXTRA".to_vec();
        let (new_pos, cur_end, done) = coord
            .flush_coalesced_buffer::<fn(u64, &[u8])>(&file, 0, 0, &mut wbuf, None, None)
            .unwrap();
        assert_eq!(new_pos, 10);
        assert_eq!(cur_end, 9);
        assert!(done);
        assert!(wbuf.is_empty());
        assert_eq!(std::fs::read(&p).unwrap(), b"0123456789");
    }

    #[test]
    fn atomic_dynamic_split_rejects_after_conn0_close_and_respects_in_flight() {
        let total = 4 * 1024 * 1024u64;
        let coord = ChunkPoolCoordinator::new(
            vec![ChunkState {
                id: 0,
                start: 0,
                end: total - 1,
                current: 0,
            }],
            [0],
            [],
        );
        // If Conn 0 already closed, dynamic split MUST fail atomically
        assert!(!coord.close_chunk0_dynamic_split());
        assert!(coord
            .try_register_dynamic_split(3 * 1024 * 1024, total, 4, 65536)
            .is_none());

        // If Conn 0 has in_flight_end too close to last_start, split MUST fail atomically
        let coord2 = ChunkPoolCoordinator::new(
            vec![ChunkState {
                id: 0,
                start: 0,
                end: total - 1,
                current: 0,
            }],
            [0],
            [],
        );
        coord2.set_in_flight_for_test(0, 3 * 1024 * 1024 - 1024);
        assert!(coord2
            .try_register_dynamic_split(3 * 1024 * 1024, total, 4, 65536)
            .is_none());

        // Normal split succeeds once and reports active when Conn 0 closes afterwards
        let coord3 = ChunkPoolCoordinator::new(
            vec![ChunkState {
                id: 0,
                start: 0,
                end: total - 1,
                current: 0,
            }],
            [0],
            [],
        );
        let plan = coord3
            .try_register_dynamic_split(3 * 1024 * 1024, total, 4, 65536)
            .expect("split should succeed");
        assert!(plan.snapshot.len() >= 2);
        // Second registration rejected
        assert!(coord3
            .try_register_dynamic_split(3 * 1024 * 1024, total, 4, 65536)
            .is_none());
        assert!(coord3.close_chunk0_dynamic_split());
    }

    #[test]
    fn priority2_and_3_never_steal_pending_or_unclaimed_chunks() {
        let chunks = vec![
            ChunkState {
                id: 0,
                start: 0,
                end: 4 * 1024 * 1024 - 1,
                current: 0,
            },
            ChunkState {
                id: 1,
                start: 4 * 1024 * 1024,
                end: 8 * 1024 * 1024 - 1,
                current: 4 * 1024 * 1024,
            },
        ];
        // Chunk 0 is pending (not actively claimed); Chunk 1 is unclaimed!
        let coord = ChunkPoolCoordinator::new(chunks, [], [0]);
        assert!(coord.try_bisect().is_none(), "Priority 3 must skip pending/unclaimed");
        coord.record_telemetry(0, 100.0, Instant::now());
        coord.record_telemetry(1, 100.0, Instant::now());
        assert!(coord.try_bisect().is_none(), "Priority 2 must skip pending/unclaimed");
    }

    #[test]
    fn dynamic_split_clamps_n_front_in_u64_without_32bit_truncation() {
        // rem_front / min_front == 2^32 (would truncate to 0 on 32-bit if cast before clamping)
        let last_start = (1u64 << 32) * (512 * 1024);
        let total = last_start + 4 * 1024 * 1024;
        let coord = ChunkPoolCoordinator::new(
            vec![ChunkState {
                id: 0,
                start: 0,
                end: total - 1,
                current: 0,
            }],
            [0],
            [],
        );
        let plan = coord
            .try_register_dynamic_split(last_start, total, 8, 65536)
            .expect("split should succeed for huge file");
        assert_eq!(plan.snapshot.len(), 8);
        assert_eq!(plan.middle_ids.len(), 6);
        assert_eq!(plan.tail_id, 7);
    }

    #[tokio::test]
    async fn flush_coalesced_buffer_async_preserves_capacity_and_respects_end() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("part_async.bin");
        let file = Arc::new(
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&p)
                .unwrap(),
        );
        let chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 9,
            current: 0,
        }];
        let coord = Arc::new(ChunkPoolCoordinator::new(chunks, [0], []));
        let mut wbuf = Vec::with_capacity(64 * 1024);
        wbuf.extend_from_slice(b"0123456789EXTRA");
        let cap_before = wbuf.capacity();

        let mut observed = Vec::new();
        let (new_pos, cur_end, done) = coord
            .flush_coalesced_buffer_async(
                &file,
                0,
                0,
                &mut wbuf,
                None,
                Some(|pos: u64, head: &[u8]| {
                    assert_eq!(pos, 0);
                    observed.extend_from_slice(head);
                }),
            )
            .await
            .unwrap();
        assert_eq!(new_pos, 10);
        assert_eq!(cur_end, 9);
        assert!(done);
        assert!(wbuf.is_empty());
        assert_eq!(
            wbuf.capacity(),
            cap_before,
            "zero-copy spawn_blocking flush must return buffer capacity intact"
        );
        assert_eq!(observed, b"0123456789");
        assert_eq!(std::fs::read(&p).unwrap(), b"0123456789");
    }
}
