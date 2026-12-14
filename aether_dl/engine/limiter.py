# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""O(1) bucketed sliding-window EWMA `SpeedMeter` and adaptive `TokenBucketLimiter`."""

from __future__ import annotations

from collections import deque
import math
import threading
import time
from typing import Callable

from .constants import HTTP_SLICE_BASE, HTTP_SLICE_MAX, HTTP_SLICE_MID, HTTP_SLICE_THROTTLED


class SpeedMeter:
    """O(1) bucketed sliding-window + time-aware EWMA transfer speed meter."""

    _BUCKET_S = 0.05  # 50ms aggregation buckets keep deque <= ~45 entries even at 10 Gbps
    _EWMA_TAU = 0.6

    def __init__(self, window_s: float = 2.0) -> None:
        self._window_s = max(0.5, float(window_s))
        self._samples: deque[list[float]] = deque()
        self._window_bytes: int = 0
        self._start_ts: float | None = None
        self._last_sample_ts: float | None = None
        self._ewma: float = 0.0

    def record(self, num_bytes: int, now: float | None = None) -> None:
        """O(1) hot-path byte recording without computing EWMA on every packet."""
        if num_bytes <= 0:
            return
        ts = time.monotonic() if now is None else now
        if self._start_ts is None:
            self._start_ts = ts
        b = int(num_bytes)
        if self._samples and (ts - self._samples[-1][0]) < self._BUCKET_S:
            self._samples[-1][1] += b
        else:
            self._samples.append([ts, float(b)])
        self._window_bytes += b

    def add(self, num_bytes: int, now: float | None = None) -> float:
        ts = time.monotonic() if now is None else now
        if num_bytes > 0:
            self.record(num_bytes, ts)
        return self.sample(ts)

    def sample(self, now: float | None = None) -> float:
        ts = time.monotonic() if now is None else now
        cutoff = ts - self._window_s
        while self._samples and self._samples[0][0] < cutoff:
            _, b = self._samples.popleft()
            self._window_bytes -= int(b)
        if self._window_bytes < 0:
            self._window_bytes = 0
        if self._start_ts is None:
            self._ewma = 0.0
            self._last_sample_ts = ts
            return 0.0
        denom = min(self._window_s, max(0.25, ts - self._start_ts))
        instant = self._window_bytes / denom
        if self._ewma <= 0.0 or instant <= 0.0:
            self._ewma = instant
        else:
            dt = max(0.01, ts - self._last_sample_ts) if self._last_sample_ts is not None else 0.2
            eff_alpha = 1.0 - math.exp(-dt / self._EWMA_TAU)
            self._ewma = (eff_alpha * instant) + ((1.0 - eff_alpha) * self._ewma)
        self._last_sample_ts = ts
        return self._ewma


class TokenBucketLimiter:
    """Thread-safe reservation-based shared bandwidth limiter across all active workers (zero starvation/jitter)."""

    def __init__(self, kbps: int = 0) -> None:
        self._lock = threading.Lock()
        self._rate_bps = max(0, kbps) * 1024
        self._burst = self._calc_burst(self._rate_bps)
        self._tokens = self._burst
        self._last = time.monotonic()
        self._next_free_mono = self._last
        self._generation = 0

    @staticmethod
    def _calc_burst(rate_bps: int) -> float:
        if rate_bps <= 0:
            return 0.0
        return max(16384.0, min(524288.0, float(rate_bps) * 0.25))

    def set_limit_kbps(self, kbps: int) -> None:
        with self._lock:
            self._rate_bps = max(0, int(kbps)) * 1024
            self._burst = self._calc_burst(self._rate_bps)
            self._tokens = self._burst
            now = time.monotonic()
            self._last = now
            self._next_free_mono = now
            self._generation += 1

    def effective_flush_bytes(self, transferred_bytes: int = 0) -> int:
        """Adaptive write coalescing threshold: 256 KiB -> 512 KiB -> 1 MiB unlimited; proportional when throttled."""
        rate = self._rate_bps
        if transferred_bytes >= 16 * 1024 * 1024:
            base = HTTP_SLICE_MAX
        elif transferred_bytes >= 2 * 1024 * 1024:
            base = HTTP_SLICE_MID
        else:
            base = HTTP_SLICE_BASE
        if rate <= 0:
            return base
        # For low limits (<= 1 MiB/s) stay <= 64 KiB for responsive pacing; for high limits scale smoothly up to 1 MiB.
        if rate <= 1024 * 1024:
            return max(16384, min(HTTP_SLICE_THROTTLED, rate // 4))
        return max(HTTP_SLICE_THROTTLED, min(base, rate // 16))

    def consume(self, num_bytes: int, stop_check: Callable[[], bool]) -> None:
        if num_bytes <= 0 or self._rate_bps <= 0:
            return
        with self._lock:
            rate = self._rate_bps
            if rate <= 0:
                return
            gen = self._generation
            now = time.monotonic()
            max_burst_s = min(0.25, self._burst / rate) if rate > 0 else 0.0
            my_dur = float(num_bytes) / float(rate)
            # Advance reservation slot atomically so concurrent workers never starve each other.
            start_slot = max(now - max_burst_s, self._next_free_mono)
            target_mono = start_slot + my_dur
            self._next_free_mono = target_mono
            self._last = now
        while True:
            now_w = time.monotonic()
            rem = target_mono - now_w
            if rem <= 0.0:
                return
            if stop_check():
                # Refund unused future reservation so pausing/cancelling one worker never stalls sibling downloads!
                refund = min(rem, my_dur)
                if refund > 0.0:
                    with self._lock:
                        if self._generation == gen:
                            self._next_free_mono = max(now_w, self._next_free_mono - refund)
                return
            if self._rate_bps <= 0 or self._generation != gen:
                return
            time.sleep(min(0.05, rem))
