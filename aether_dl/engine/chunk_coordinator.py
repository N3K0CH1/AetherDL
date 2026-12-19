# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Dynamic HTTP chunk work-stealing, `in_flight_end`-safe straggler bisection, and chunk pool coordinator."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
import threading
import time
import traceback
from typing import Callable

from ..fs_io import _InsufficientDiskSpaceError, _is_disk_full_error, _pwrite_all, _resolve_facade_attr
from .constants import DYNAMIC_SPLIT_MIN_BYTES
from .limiter import SpeedMeter

_ORIG_PWRITE_ALL = _pwrite_all


def _try_bisect_straggler(
    chunks: list[dict[str, int]],
    *,
    min_split_bytes: int = DYNAMIC_SPLIT_MIN_BYTES,
    max_total_chunks: int = 128,
    in_flight_end: dict[int, int] | None = None,
) -> int | None:
    """Bisect the largest remaining active chunk in-place (caller holds chunk/state lock).

    Returns the newly appended chunk index so an idle worker can steal the upper half
    using its already-open keep-alive client without opening any extra concurrency.
    Respects `in_flight_end` so an active out-of-lock pwrite can never overshoot `victim['end']`.
    """
    if len(chunks) >= max_total_chunks:
        return None
    best_idx = -1
    best_rem = 0
    for idx, ch in enumerate(chunks):
        eff_cur = max(ch["current"], (in_flight_end.get(idx, 0) if in_flight_end else 0))
        rem = (ch["end"] - eff_cur) + 1
        if rem > best_rem:
            best_rem = rem
            best_idx = idx
    if best_idx < 0 or best_rem < min_split_bytes or best_rem < 2:
        return None
    victim = chunks[best_idx]
    cur = max(victim["current"], (in_flight_end.get(best_idx, 0) if in_flight_end else 0))
    old_end = victim["end"]
    mid = cur + ((old_end - cur + 1) // 2)
    if mid <= cur or mid > old_end:
        return None
    victim["end"] = mid - 1
    new_id = len(chunks)
    chunks.append({"id": new_id, "start": mid, "end": old_end, "current": mid})
    return new_id


class ChunkPoolCoordinator:
    """Thread-safe coordinator for out-of-lock `pwrite` flushing, peer yielding, and dynamic straggler work-stealing."""

    def __init__(
        self,
        chunks: list[dict[str, int]],
        *,
        lock: threading.Lock | None = None,
        initial_workers: Iterable[int] = (),
        pending_chunks: Iterable[int] = (),
        min_split_bytes: int | None = None,
        max_total_chunks: int | None = None,
    ) -> None:
        self.chunks = chunks
        self.lock = lock if lock is not None else threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.in_flight_end: dict[int, int] = {}
        init_list = list(initial_workers)
        self.alive_workers: set[int] = set(init_list)
        self.claimed_chunks: dict[int, int] = {w_id: w_id for w_id in init_list}
        self.pending_queue: deque[int] = deque(pending_chunks)
        self.min_split_bytes: int | None = int(min_split_bytes) if min_split_bytes is not None else None
        self.max_total_chunks: int | None = int(max_total_chunks) if max_total_chunks is not None else None
        self.bisect_version: int = 0
        now_init = time.monotonic()
        self.chunk_claimed_ts: dict[int, float] = {w_id: now_init for w_id in init_list}
        self.chunk_last_byte_ts: dict[int, float] = {}
        self.chunk_speed_ewma: dict[int, float] = {}
        self.stall_exempt_fn: Callable[[int], bool] | None = None
        self._min_stall_s: float = 2.0

    def notify_all(self) -> None:
        """Wake any backup stealer workers parked on `self.cond`."""
        with self.lock:
            self.cond.notify_all()

    def register_claimed_chunks_locked(self, chunk_ids: Iterable[int]) -> None:
        """Record claim timestamps for dynamically spawned chunks so pre-first-byte stall rescue covers them."""
        now = time.monotonic()
        for cid in chunk_ids:
            self.chunk_claimed_ts.setdefault(int(cid), now)

    def has_other_alive_workers_locked(self, worker_id: int) -> bool:
        """Return True if at least one peer worker other than `worker_id` is still alive (caller holds `self.lock`)."""
        for wid in self.alive_workers:
            if wid != worker_id:
                return True
        return False

    def remaining_bytes_for(self, chunk_idx: int, buffered_offset: int) -> int:
        """Return remaining unread byte budget for `chunk_idx` given `pos + len(wbuf)`."""
        with self.lock:
            cur_end = self.chunks[chunk_idx]["end"]
        return max(0, (cur_end - buffered_offset) + 1)

    def flush_coalesced_buffer(
        self,
        fd: int,
        chunk_idx: int,
        pos: int,
        wbuf: bytearray,
        *,
        io_fallback_lock: threading.Lock,
        meter: SpeedMeter | None = None,
        on_written: Callable[[int, bytes], None] | None = None,
    ) -> tuple[int, int, bool]:
        """Write `wbuf` at `pos` zero-copy out-of-lock while guarding `in_flight_end[chunk_idx]` against concurrent bisection.

        Returns `(new_pos, current_end, chunk_finished)`.
        """
        if not wbuf:
            with self.lock:
                cur_end = self.chunks[chunk_idx]["end"]
                return pos, cur_end, pos > cur_end
        with self.lock:
            cur_end = self.chunks[chunk_idx]["end"]
            rem_now = (cur_end - pos) + 1
            if rem_now <= 0:
                wbuf.clear()
                return pos, cur_end, True
            n_write = rem_now if len(wbuf) > rem_now else len(wbuf)
            self.in_flight_end[chunk_idx] = pos + n_write
        pwrite_fn = (
            _pwrite_all
            if _pwrite_all is not _ORIG_PWRITE_ALL
            else _resolve_facade_attr(
                "aether_dl.downloader",
                "_pwrite_all",
                _pwrite_all,
                _ORIG_PWRITE_ALL,
                "aether_dl.fs_io",
            )
        )
        head_copy = bytes(wbuf[: min(n_write, 8192)]) if on_written is not None else None
        mv = memoryview(wbuf)[:n_write]
        try:
            pwrite_fn(fd, mv, pos, fallback_lock=io_fallback_lock)
        except Exception as exc:
            try:
                with self.lock:
                    self.in_flight_end.pop(chunk_idx, None)
            finally:
                mv.release()
                try:
                    wbuf.clear()
                except BufferError:
                    # A traceback frame may still pin a buffer export on `wbuf`; drop those frame locals and retry
                    # so the original OSError (ENOSPC / I/O) is never masked by a BufferError.
                    traceback.clear_frames(exc.__traceback__)
                    try:
                        wbuf.clear()
                    except BufferError:
                        pass
            if isinstance(exc, OSError) and _is_disk_full_error(exc):
                raise _InsufficientDiskSpaceError(
                    "Disk became full while writing download — free up space and retry."
                ) from exc
            raise
        mv.release()
        wbuf.clear()
        prev_pos = pos
        new_pos = pos + n_write
        now = time.monotonic()
        with self.lock:
            self.chunks[chunk_idx]["current"] = new_pos
            self.in_flight_end.pop(chunk_idx, None)
            prev_ts = self.chunk_last_byte_ts.get(chunk_idx)
            self.chunk_last_byte_ts[chunk_idx] = now
            if prev_ts is not None and (now - prev_ts) >= 0.005:
                inst = n_write / (now - prev_ts)
                old_sp = self.chunk_speed_ewma.get(chunk_idx, 0.0)
                self.chunk_speed_ewma[chunk_idx] = inst if old_sp <= 0.0 else (0.35 * inst + 0.65 * old_sp)
            if meter is not None:
                meter.record(n_write, now)
            cur_end = self.chunks[chunk_idx]["end"]
        if on_written is not None and head_copy is not None:
            on_written(prev_pos, head_copy)
        return new_pos, cur_end, new_pos > cur_end

    def bisect_largest_locked(
        self,
        *,
        bisect_fn: Callable[..., int | None] = _try_bisect_straggler,
        min_stall_s: float | None = None,
    ) -> int | None:
        """ETA-aware, speed-weighted straggler bisection (caller holds `self.lock`), prioritizing stalled/slow chunks."""
        max_chunks = self.max_total_chunks or 128
        min_split = self.min_split_bytes if self.min_split_bytes is not None else DYNAMIC_SPLIT_MIN_BYTES
        is_default_bisector = bisect_fn is _try_bisect_straggler or (
            getattr(bisect_fn, "__name__", "") == "_try_bisect_straggler"
            and _resolve_facade_attr(
                "aether_dl.downloader",
                "_try_bisect_straggler",
                _try_bisect_straggler,
                _try_bisect_straggler,
                "aether_dl.engine.chunk_coordinator",
            )
            is _try_bisect_straggler
        )
        if not is_default_bisector:
            kw: dict[str, object] = {"in_flight_end": self.in_flight_end}
            if self.min_split_bytes is not None:
                kw["min_split_bytes"] = self.min_split_bytes
            if self.max_total_chunks is not None:
                kw["max_total_chunks"] = self.max_total_chunks
            new_id = bisect_fn(self.chunks, **kw)
            if new_id is not None:
                self.bisect_version += 1
            return new_id

        if len(self.chunks) >= max_chunks:
            return None

        now = time.monotonic()
        observed_speeds = sorted(sp for sp in self.chunk_speed_ewma.values() if sp > 0.0)
        ref_sp = observed_speeds[len(observed_speeds) // 2] if observed_speeds else 0.0
        has_speed_telemetry = bool(observed_speeds)

        # Priority 1: Rescuing stalled active chunks (post-first-byte >= eff_stall_s or pre-first-byte >= 2*eff_stall_s) down to 64 KiB.
        eff_stall_s = max(2.0, float(self._min_stall_s if min_stall_s is None else min_stall_s))
        pre_first_stall_s = max(4.0, eff_stall_s * 2.0)
        pending_set = set(self.pending_queue)
        active_claimed = set(self.claimed_chunks.values())
        stalled_idx = -1
        stalled_rem = 0
        stalled_min = min(64 * 1024, max(2, min_split))
        for idx, ch in enumerate(self.chunks):
            if idx in pending_set or idx not in active_claimed:
                continue
            if self.stall_exempt_fn is not None:
                try:
                    if self.stall_exempt_fn(idx):
                        continue
                except Exception:
                    pass
            eff_cur = max(ch["current"], self.in_flight_end.get(idx, 0))
            rem = (ch["end"] - eff_cur) + 1
            if rem < stalled_min:
                continue
            last_ts = self.chunk_last_byte_ts.get(idx)
            claimed_ts = self.chunk_claimed_ts.get(idx)
            is_stalled = (last_ts is not None and (now - last_ts) >= eff_stall_s) or (
                last_ts is None and claimed_ts is not None and (now - claimed_ts) >= pre_first_stall_s
            )
            if is_stalled and rem > stalled_rem:
                stalled_rem = rem
                stalled_idx = idx

        if stalled_idx >= 0:
            victim = self.chunks[stalled_idx]
            cur = max(victim["current"], self.in_flight_end.get(stalled_idx, 0))
            old_end = victim["end"]
            rem = (old_end - cur) + 1
            # Steal 75% of a stalled chunk in one shot (leave at least 32 KiB / 1 byte for victim in case it recovers).
            victim_share = max(1, min(rem // 2, max(32 * 1024, rem // 4)))
            mid = cur + victim_share
            if cur < mid <= old_end:
                victim["end"] = mid - 1
                rid = len(self.chunks)
                self.chunks.append({"id": rid, "start": mid, "end": old_end, "current": mid})
                self.bisect_version += 1
                return rid

        # Priority 2: When speed telemetry is active, pick highest-ETA candidate (skipping hot sockets finishing < 0.5s)
        # and use speed-weighted proportional splits so slow/dripping stragglers are rescued in 1-2 hops.
        if has_speed_telemetry:
            best_idx = -1
            best_eta = 0.0
            best_sp = 0.0
            drip_min = min(256 * 1024, max(2, min_split))
            for idx, ch in enumerate(self.chunks):
                eff_cur = max(ch["current"], self.in_flight_end.get(idx, 0))
                rem = (ch["end"] - eff_cur) + 1
                if rem < drip_min:
                    continue
                sp = self.chunk_speed_ewma.get(idx, 0.0)
                is_dripping = ref_sp > 0.0 and sp > 0.0 and sp < (0.25 * ref_sp) and (rem / sp) > 1.5
                if rem < min_split and not is_dripping:
                    continue
                eff_sp = sp if sp > 0.0 else ref_sp
                eta = rem / max(eff_sp, 1.0)
                # Do not tear down a warm socket that will finish in < 0.5s before a new Range TTFB even lands!
                if sp > 0.0 and len(observed_speeds) >= 2 and eta < 0.5 and not is_dripping:
                    continue
                if eta > best_eta:
                    best_eta = eta
                    best_idx = idx
                    best_sp = sp
            if best_idx >= 0:
                victim = self.chunks[best_idx]
                cur = max(victim["current"], self.in_flight_end.get(best_idx, 0))
                old_end = victim["end"]
                rem = (old_end - cur) + 1
                if best_sp > 0.0 and ref_sp > best_sp * 1.5:
                    prop_share = int(rem * best_sp / (best_sp + ref_sp))
                    victim_share = max(1, min(rem // 2, max(64 * 1024, rem // 8, prop_share)))
                else:
                    victim_share = rem // 2
                mid = cur + victim_share
                if cur < mid <= old_end:
                    victim["end"] = mid - 1
                    rid = len(self.chunks)
                    self.chunks.append({"id": rid, "start": mid, "end": old_end, "current": mid})
                    self.bisect_version += 1
                    return rid
            return None

        # Priority 3: Cold-start / unit-test fallback without speed telemetry yet -> standard 50/50 largest split.
        kw_cold: dict[str, object] = {
            "in_flight_end": self.in_flight_end,
            "min_split_bytes": min_split,
            "max_total_chunks": max_chunks,
        }
        new_id = bisect_fn(self.chunks, **kw_cold)
        if new_id is not None:
            self.bisect_version += 1
        return new_id

    def yield_chunk_to_peer_locked(self, worker_id: int, chunk_idx: int, *, allow: bool = True) -> bool:
        """Hand `chunk_idx` back to `pending_queue` if at least one peer worker is alive (caller holds `self.lock`)."""
        if not allow or not self.has_other_alive_workers_locked(worker_id):
            return False
        self.claimed_chunks.pop(worker_id, None)
        self.chunk_last_byte_ts.pop(chunk_idx, None)
        self.pending_queue.append(chunk_idx)
        self.alive_workers.discard(worker_id)
        self.cond.notify_all()
        return True

    def claim_next_chunk(
        self,
        worker_id: int,
        *,
        should_stop: Callable[[], bool],
        can_bisect: Callable[[], bool],
        can_wait_for_peers: bool,
        bisect_fn: Callable[..., int | None] = _try_bisect_straggler,
    ) -> tuple[int | None, list[dict[str, int]] | None, int]:
        """Claim the next queued or bisected chunk for `worker_id`, waiting briefly for active peers if eligible."""
        bisect_snap: list[dict[str, int]] | None = None
        bisect_done = 0
        next_idx: int | None = None
        with self.lock:
            self.claimed_chunks.pop(worker_id, None)
            self.cond.notify_all()
            while True:
                if should_stop():
                    self.alive_workers.discard(worker_id)
                    self.cond.notify_all()
                    break
                if self.pending_queue:
                    next_idx = self.pending_queue.popleft()
                    self.claimed_chunks[worker_id] = next_idx
                    self.chunk_claimed_ts[next_idx] = time.monotonic()
                    break
                cand_bisect = self.bisect_largest_locked(bisect_fn=bisect_fn) if can_bisect() else None
                if cand_bisect is not None:
                    next_idx = cand_bisect
                    self.claimed_chunks[worker_id] = next_idx
                    self.chunk_claimed_ts[next_idx] = time.monotonic()
                    bisect_snap = [dict(ch) for ch in self.chunks]
                    bisect_done = sum(ch["current"] - ch["start"] for ch in self.chunks)
                    break
                if self.claimed_chunks and can_wait_for_peers:
                    self.cond.wait(timeout=0.4)
                    continue
                self.alive_workers.discard(worker_id)
                self.cond.notify_all()
                break
        return next_idx, bisect_snap, bisect_done

    def release_worker(self, worker_id: int) -> None:
        """Unclaim any chunk held by `worker_id`, mark it exited, and wake waiting peers."""
        with self.lock:
            self.claimed_chunks.pop(worker_id, None)
            self.alive_workers.discard(worker_id)
            self.cond.notify_all()
