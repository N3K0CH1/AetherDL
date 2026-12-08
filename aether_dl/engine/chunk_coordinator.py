# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Dynamic HTTP chunk work-stealing, `in_flight_end`-safe straggler bisection, and chunk pool coordinator."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
import threading
import time
from typing import Callable

from ..fs_io import _pwrite_all, _resolve_facade_attr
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

    def notify_all(self) -> None:
        """Wake any backup stealer workers parked on `self.cond`."""
        with self.lock:
            self.cond.notify_all()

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
        """Write `wbuf` at `pos` out-of-lock while guarding `in_flight_end[chunk_idx]` against concurrent bisection.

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
            to_write = bytes(wbuf[:rem_now]) if len(wbuf) > rem_now else bytes(wbuf)
            wbuf.clear()
            self.in_flight_end[chunk_idx] = pos + len(to_write)
        pwrite_fn = _resolve_facade_attr(
            "aether_dl.downloader",
            "_pwrite_all",
            _pwrite_all,
            _ORIG_PWRITE_ALL,
            "aether_dl.fs_io",
        )
        try:
            pwrite_fn(fd, to_write, pos, fallback_lock=io_fallback_lock)
        except Exception:
            with self.lock:
                self.in_flight_end.pop(chunk_idx, None)
            raise
        prev_pos = pos
        new_pos = pos + len(to_write)
        if on_written is not None:
            on_written(prev_pos, to_write)
        now = time.monotonic()
        with self.lock:
            self.chunks[chunk_idx]["current"] = new_pos
            self.in_flight_end.pop(chunk_idx, None)
            if meter is not None:
                meter.record(len(to_write), now)
            cur_end = self.chunks[chunk_idx]["end"]
        return new_pos, cur_end, new_pos > cur_end

    def bisect_largest_locked(
        self,
        *,
        bisect_fn: Callable[..., int | None] = _try_bisect_straggler,
    ) -> int | None:
        """Bisect the largest remaining active chunk (caller holds `self.lock`)."""
        kw: dict[str, object] = {"in_flight_end": self.in_flight_end}
        if self.min_split_bytes is not None:
            kw["min_split_bytes"] = self.min_split_bytes
        if self.max_total_chunks is not None:
            kw["max_total_chunks"] = self.max_total_chunks
        return bisect_fn(self.chunks, **kw)

    def yield_chunk_to_peer_locked(self, worker_id: int, chunk_idx: int, *, allow: bool = True) -> bool:
        """Hand `chunk_idx` back to `pending_queue` if at least one peer worker is alive (caller holds `self.lock`)."""
        if not allow or not self.has_other_alive_workers_locked(worker_id):
            return False
        self.claimed_chunks.pop(worker_id, None)
        self.pending_queue.append(chunk_idx)
        self.alive_workers.discard(worker_id)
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
                    break
                cand_bisect = self.bisect_largest_locked(bisect_fn=bisect_fn) if can_bisect() else None
                if cand_bisect is not None:
                    next_idx = cand_bisect
                    self.claimed_chunks[worker_id] = next_idx
                    bisect_snap = [dict(ch) for ch in self.chunks]
                    bisect_done = sum(ch["current"] - ch["start"] for ch in self.chunks)
                    break
                if self.claimed_chunks and can_wait_for_peers:
                    self.cond.wait(timeout=0.1)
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
