# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Dynamic HTTP chunk work-stealing, `in_flight_end`-safe straggler bisection, and chunk pool coordinator."""

from __future__ import annotations

from collections import deque
import threading
import time
from typing import Callable

from ..fs_io import _pwrite_all
from .constants import DYNAMIC_SPLIT_MIN_BYTES
from .limiter import SpeedMeter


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
    """Reusable thread-safe coordinator for out-of-lock `pwrite` flushing and dynamic straggler work-stealing."""

    def __init__(
        self,
        chunks: list[dict[str, int]],
        *,
        lock: threading.Lock | None = None,
        min_split_bytes: int = DYNAMIC_SPLIT_MIN_BYTES,
        max_total_chunks: int = 128,
    ) -> None:
        self.chunks = chunks
        self.lock = lock if lock is not None else threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.in_flight_end: dict[int, int] = {}
        self.pending_queue: deque[int] = deque()
        self.claimed_chunks: dict[int, int] = {}
        self.min_split_bytes = int(min_split_bytes)
        self.max_total_chunks = int(max_total_chunks)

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
        bisect_fn: Callable[..., int | None] = _try_bisect_straggler,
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
        try:
            _pwrite_all(fd, to_write, pos, fallback_lock=io_fallback_lock)
        except Exception:
            with self.lock:
                self.in_flight_end.pop(chunk_idx, None)
            raise
        new_pos = pos + len(to_write)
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
        return bisect_fn(
            self.chunks,
            min_split_bytes=self.min_split_bytes,
            max_total_chunks=self.max_total_chunks,
            in_flight_end=self.in_flight_end,
        )
