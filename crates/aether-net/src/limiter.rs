// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! O(1) 50ms-bucketed sliding-window EWMA `SpeedMeter` and reservation-based
//! `TokenBucketLimiter` with adaptive write coalescing and tail-only cancel refunds.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::{
    HTTP_SLICE_BASE, HTTP_SLICE_MAX, HTTP_SLICE_MID, HTTP_SLICE_PEAK, HTTP_SLICE_THROTTLED,
};

/// O(1) 50ms-bucketed sliding-window + time-aware EWMA transfer speed meter.
///
/// Aggregates incoming byte counts into 50ms buckets over a configurable sliding
/// window (default 2.0s), smooths via time-aware EWMA (`tau = 0.6s`), and decays
/// cleanly to `0.0` after 2.5s of stall.
#[derive(Debug, Clone)]
pub struct SpeedMeter {
    window_s: f64,
    samples: VecDeque<(Instant, u64)>,
    window_bytes: u64,
    start_ts: Option<Instant>,
    last_record_ts: Option<Instant>,
    last_sample_ts: Option<Instant>,
    ewma: f64,
}

impl Default for SpeedMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeedMeter {
    /// 50ms aggregation buckets keep the deque <= ~45 entries even at 10 Gbps.
    pub const BUCKET_SECS: f64 = 0.05;
    /// EWMA time constant (seconds).
    pub const EWMA_TAU: f64 = 0.6;
    /// Inactivity duration after which speed decays cleanly to `0.0`.
    pub const STALL_DECAY_SECS: f64 = 2.5;

    pub fn new() -> Self {
        Self::with_window(2.0)
    }

    pub fn with_window(window_s: f64) -> Self {
        Self {
            window_s: window_s.max(0.5),
            samples: VecDeque::with_capacity(64),
            window_bytes: 0,
            start_ts: None,
            last_record_ts: None,
            last_sample_ts: None,
            ewma: 0.0,
        }
    }

    pub fn reset(&mut self) {
        self.samples.clear();
        self.window_bytes = 0;
        self.start_ts = None;
        self.last_record_ts = None;
        self.last_sample_ts = None;
        self.ewma = 0.0;
    }

    /// O(1) hot-path byte recording without computing EWMA on every packet.
    pub fn record(&mut self, num_bytes: u64) {
        self.record_at(num_bytes, Instant::now());
    }

    /// Deterministic timestamped recording for testing and batch updates.
    pub fn record_at(&mut self, num_bytes: u64, now: Instant) {
        if num_bytes == 0 {
            return;
        }
        if self.start_ts.is_none() {
            self.start_ts = Some(now);
        }
        self.last_record_ts = Some(now);
        if let Some((last_ts, last_bytes)) = self.samples.back_mut() {
            let elapsed = now.saturating_duration_since(*last_ts).as_secs_f64();
            if elapsed < Self::BUCKET_SECS {
                *last_bytes = last_bytes.saturating_add(num_bytes);
                self.window_bytes = self.window_bytes.saturating_add(num_bytes);
                return;
            }
        }
        self.samples.push_back((now, num_bytes));
        self.window_bytes = self.window_bytes.saturating_add(num_bytes);
    }

    /// Record bytes and immediately compute the updated smoothed speed (bytes/sec).
    pub fn add(&mut self, num_bytes: u64) -> f64 {
        let now = Instant::now();
        if num_bytes > 0 {
            self.record_at(num_bytes, now);
        }
        self.sample_at(now)
    }

    /// Compute the current smoothed transfer speed in bytes/sec.
    pub fn sample(&mut self) -> f64 {
        self.sample_at(Instant::now())
    }

    /// Deterministic timestamped speed calculation.
    #[optimize(speed)]
    pub fn sample_at(&mut self, now: Instant) -> f64 {
        let window_dur = Duration::from_secs_f64(self.window_s);
        while let Some(&(ts, bytes)) = self.samples.front() {
            if now.saturating_duration_since(ts) > window_dur {
                self.samples.pop_front();
                self.window_bytes = self.window_bytes.saturating_sub(bytes);
            } else {
                break;
            }
        }

        let Some(start) = self.start_ts else {
            self.ewma = 0.0;
            self.last_sample_ts = Some(now);
            return 0.0;
        };

        // Explicit 2.5s stall decay to 0.0 so UI never shows stale trailing speed.
        if let Some(last_rec) = self.last_record_ts
            && now.saturating_duration_since(last_rec).as_secs_f64() >= Self::STALL_DECAY_SECS {
                self.samples.clear();
                self.window_bytes = 0;
                self.ewma = 0.0;
                self.last_sample_ts = Some(now);
                return 0.0;
            }

        let elapsed_since_start = now.saturating_duration_since(start).as_secs_f64();
        let denom = self.window_s.min(elapsed_since_start.max(0.25));
        let instant = self.window_bytes as f64 / denom;

        if self.ewma <= 0.0 || instant <= 0.0 {
            self.ewma = instant;
        } else {
            let dt = self
                .last_sample_ts
                .map(|prev| now.saturating_duration_since(prev).as_secs_f64().max(0.01))
                .unwrap_or(0.2);
            let alpha = 1.0 - (-dt / Self::EWMA_TAU).exp();
            self.ewma = (alpha * instant) + ((1.0 - alpha) * self.ewma);
        }
        self.last_sample_ts = Some(now);
        self.ewma
    }
}

struct LimiterState {
    rate_bps: u64,
    burst_bytes: f64,
    epoch: Instant,
    /// Reservation cursor in seconds relative to `epoch` (always monotonic within a generation).
    next_free_secs: f64,
    generation: u64,
}

/// Thread-safe, async-friendly reservation-based shared bandwidth limiter across all active workers.
///
/// Advances an atomic reservation cursor (`next_free`) so concurrent workers never starve
/// each other, sleeps in <=50ms slices for fast pause/cancel responsiveness, performs
/// tail-only refunds on cancellation (never rewinding into a sibling's reservation),
/// and supports live speed-cap changes via a generation counter.
pub struct TokenBucketLimiter {
    state: Mutex<LimiterState>,
    rate_bps_fast: AtomicU64,
    generation_fast: AtomicU64,
}

impl Default for TokenBucketLimiter {
    fn default() -> Self {
        Self::new(0)
    }
}

impl TokenBucketLimiter {
    pub const MIN_BURST_BYTES: f64 = 16.0 * 1024.0;
    pub const MAX_BURST_BYTES: f64 = 8.0 * 1024.0 * 1024.0;
    pub const SLEEP_SLICE: Duration = Duration::from_millis(50);

    pub fn new(kbps: u64) -> Self {
        let rate_bps = kbps.saturating_mul(1024);
        let burst_bytes = Self::calc_burst(rate_bps);
        Self {
            state: Mutex::new(LimiterState {
                rate_bps,
                burst_bytes,
                epoch: Instant::now(),
                next_free_secs: 0.0,
                generation: 0,
            }),
            rate_bps_fast: AtomicU64::new(rate_bps),
            generation_fast: AtomicU64::new(0),
        }
    }

    pub fn calc_burst(rate_bps: u64) -> f64 {
        if rate_bps == 0 {
            return 0.0;
        }
        (rate_bps as f64 * 0.25).clamp(Self::MIN_BURST_BYTES, Self::MAX_BURST_BYTES)
    }

    /// Dynamically update the global bandwidth cap in KiB/s (`0` = unlimited).
    pub fn set_limit_kbps(&self, kbps: u64) {
        let rate_bps = kbps.saturating_mul(1024);
        let mut st = self.state.lock();
        let now_s = st.epoch.elapsed().as_secs_f64();
        st.rate_bps = rate_bps;
        st.burst_bytes = Self::calc_burst(rate_bps);
        st.next_free_secs = now_s;
        st.generation = st.generation.wrapping_add(1);
        let new_gen = st.generation;
        self.rate_bps_fast.store(rate_bps, Ordering::Release);
        self.generation_fast.store(new_gen, Ordering::Release);
    }

    #[inline]
    pub fn rate_bps(&self) -> u64 {
        self.rate_bps_fast.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn limit_kbps(&self) -> u64 {
        self.rate_bps() / 1024
    }

    #[inline]
    pub fn is_throttled(&self) -> bool {
        self.rate_bps() > 0
    }

    /// Adaptive coalesced write flush threshold:
    /// - Unlimited: `256 KiB` -> `512 KiB` (`>= 2 MiB`) -> `1 MiB` (`>= 16 MiB`) -> `2 MiB` (`>= 64 MiB`).
    /// - Throttled (`<= 1 MiB/s`): `clamp(16 KiB, 64 KiB, rate / 4)`.
    /// - Throttled (`> 1 MiB/s`): `clamp(64 KiB, base, rate / 16)`.
    pub fn effective_flush_bytes(&self, transferred_bytes: u64) -> usize {
        let base = if transferred_bytes >= 64 * 1024 * 1024 {
            HTTP_SLICE_PEAK
        } else if transferred_bytes >= 16 * 1024 * 1024 {
            HTTP_SLICE_MAX
        } else if transferred_bytes >= 2 * 1024 * 1024 {
            HTTP_SLICE_MID
        } else {
            HTTP_SLICE_BASE
        };
        let rate = self.rate_bps();
        if rate == 0 {
            return base;
        }
        if rate <= 1024 * 1024 {
            (rate / 4).clamp(16 * 1024, HTTP_SLICE_THROTTLED as u64) as usize
        } else {
            (rate / 16).clamp(HTTP_SLICE_THROTTLED as u64, base as u64) as usize
        }
    }

    /// Reserve bandwidth for `num_bytes`, returning `(epoch, target_secs, my_dur, generation)`
    /// or `None` if unlimited.
    fn reserve(&self, num_bytes: u64) -> Option<(Instant, f64, f64, u64)> {
        if num_bytes == 0 || self.rate_bps_fast.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let mut st = self.state.lock();
        if st.rate_bps == 0 {
            return None;
        }
        let now_s = st.epoch.elapsed().as_secs_f64();
        let max_burst_s = (st.burst_bytes / st.rate_bps as f64).min(0.25);
        let my_dur = num_bytes as f64 / st.rate_bps as f64;
        let start_slot = (now_s - max_burst_s).max(st.next_free_secs);
        let target_s = start_slot + my_dur;
        st.next_free_secs = target_s;
        Some((st.epoch, target_s, my_dur, st.generation))
    }

    /// Tail-only refund: only rewind `next_free_secs` if our reservation is still at the tail
    /// of the current generation so a sibling worker's slot is never stolen.
    fn refund_tail(&self, now_s: f64, target_s: f64, my_dur: f64, epoch_gen: u64) {
        let rem = (target_s - now_s).max(0.0);
        let refund = rem.min(my_dur);
        if refund <= 0.0 {
            return;
        }
        let mut st = self.state.lock();
        if st.generation == epoch_gen && (st.next_free_secs - target_s).abs() < 1e-6 {
            st.next_free_secs = now_s.max(st.next_free_secs - refund);
        }
    }

    /// Asynchronously pace `num_bytes`, checking `stop_check` every <=50ms.
    pub async fn consume_async<F>(&self, num_bytes: u64, stop_check: F)
    where
        F: Fn() -> bool,
    {
        let Some((epoch, target_s, my_dur, epoch_gen)) = self.reserve(num_bytes) else {
            return;
        };
        loop {
            let now_s = epoch.elapsed().as_secs_f64();
            let rem = target_s - now_s;
            if rem <= 0.0 {
                return;
            }
            if stop_check() {
                self.refund_tail(now_s, target_s, my_dur, epoch_gen);
                return;
            }
            if self.rate_bps_fast.load(Ordering::Acquire) == 0
                || self.generation_fast.load(Ordering::Acquire) != epoch_gen
            {
                return;
            }
            let wait = Duration::from_secs_f64(rem).min(Self::SLEEP_SLICE);
            tokio::time::sleep(wait).await;
        }
    }

    /// Blocking version of `consume_async` for synchronous worker threads.
    pub fn consume_blocking<F>(&self, num_bytes: u64, stop_check: F)
    where
        F: Fn() -> bool,
    {
        let Some((epoch, target_s, my_dur, epoch_gen)) = self.reserve(num_bytes) else {
            return;
        };
        loop {
            let now_s = epoch.elapsed().as_secs_f64();
            let rem = target_s - now_s;
            if rem <= 0.0 {
                return;
            }
            if stop_check() {
                self.refund_tail(now_s, target_s, my_dur, epoch_gen);
                return;
            }
            if self.rate_bps_fast.load(Ordering::Acquire) == 0
                || self.generation_fast.load(Ordering::Acquire) != epoch_gen
            {
                return;
            }
            let wait = Duration::from_secs_f64(rem).min(Self::SLEEP_SLICE);
            std::thread::sleep(wait);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    #[test]
    fn speed_meter_buckets_ewma_and_stall_decay() {
        let mut meter = SpeedMeter::new();
        let t0 = Instant::now();
        assert_eq!(meter.sample_at(t0), 0.0);

        // Record 1 MiB over 1 second in 100ms increments
        for i in 0..10 {
            let ts = t0 + Duration::from_millis(i * 100);
            meter.record_at(100_000, ts);
        }
        let s1 = meter.sample_at(t0 + Duration::from_secs(1));
        assert!(s1 > 700_000.0 && s1 < 1_300_000.0, "unexpected speed: {s1}");

        // Stall >= 2.5s decays cleanly to 0.0
        let s_stalled = meter.sample_at(t0 + Duration::from_millis(3600));
        assert_eq!(s_stalled, 0.0);
    }

    #[test]
    fn limiter_adaptive_flush_thresholds() {
        let lim = TokenBucketLimiter::new(0);
        assert_eq!(lim.effective_flush_bytes(0), 256 * 1024);
        assert_eq!(lim.effective_flush_bytes(2 * 1024 * 1024), 512 * 1024);
        assert_eq!(lim.effective_flush_bytes(16 * 1024 * 1024), 1024 * 1024);
        assert_eq!(lim.effective_flush_bytes(64 * 1024 * 1024), 2 * 1024 * 1024);

        lim.set_limit_kbps(512); // 512 KiB/s -> <= 1 MiB/s -> <= 64 KiB
        assert_eq!(lim.effective_flush_bytes(0), 64 * 1024);
        lim.set_limit_kbps(64); // 64 KiB/s -> rate/4 = 16 KiB
        assert_eq!(lim.effective_flush_bytes(0), 16 * 1024);

        // Huge rates (> 32-bit usize::MAX * 16) must clamp in u64 before casting to usize
        lim.set_limit_kbps(1u64 << 26); // 64 GiB/s -> rate / 16 == 2^32 (would truncate to 0 on 32-bit)
        assert_eq!(lim.effective_flush_bytes(0), 256 * 1024);
        assert_eq!(lim.effective_flush_bytes(2 * 1024 * 1024), 512 * 1024);
        assert_eq!(lim.effective_flush_bytes(16 * 1024 * 1024), 1024 * 1024);
        assert_eq!(lim.effective_flush_bytes(64 * 1024 * 1024), 2 * 1024 * 1024);
        lim.set_limit_kbps(u64::MAX);
        assert_eq!(lim.effective_flush_bytes(16 * 1024 * 1024), 1024 * 1024);
        assert_eq!(lim.effective_flush_bytes(64 * 1024 * 1024), 2 * 1024 * 1024);

        // High-rate burst scales smoothly up to 8 MiB (0.25s of 32 MiB/s)
        assert_eq!(
            TokenBucketLimiter::calc_burst(16 * 1024 * 1024),
            4.0 * 1024.0 * 1024.0
        );
        assert_eq!(
            TokenBucketLimiter::calc_burst(100 * 1024 * 1024),
            8.0 * 1024.0 * 1024.0
        );
    }

    #[tokio::test]
    async fn limiter_paces_and_refunds_tail_on_cancel() {
        let lim = Arc::new(TokenBucketLimiter::new(256)); // 256 KiB/s, burst 64 KiB
        let stop = Arc::new(AtomicBool::new(false));
        let t0 = Instant::now();
        // First 64 KiB uses burst; next 64 KiB takes ~250ms
        lim.consume_async(128 * 1024, || stop.load(Ordering::Relaxed))
            .await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(180),
            "expected pacing >= 180ms, got {:?}",
            elapsed
        );

        // Cancel a large reservation and verify tail refund frees immediately for next caller
        let stop2 = Arc::new(AtomicBool::new(true));
        lim.consume_async(1024 * 1024, || stop2.load(Ordering::Relaxed))
            .await;
        let t1 = Instant::now();
        lim.consume_async(16 * 1024, || false).await;
        assert!(
            t1.elapsed() < Duration::from_millis(250),
            "tail refund did not rewind cancelled reservation: {:?}",
            t1.elapsed()
        );
    }

    #[tokio::test]
    async fn limiter_live_rate_update_unblocks_waiter() {
        let lim = Arc::new(TokenBucketLimiter::new(16)); // very slow: 16 KiB/s
        let lim2 = lim.clone();
        let handle = tokio::spawn(async move {
            let t0 = Instant::now();
            lim2.consume_async(128 * 1024, || false).await;
            t0.elapsed()
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        lim.set_limit_kbps(0); // remove cap live
        let elapsed = handle.await.unwrap();
        assert!(
            elapsed < Duration::from_millis(500),
            "waiter did not unblock on live rate removal: {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn limiter_high_rate_burst_and_steady_accuracy() {
        // 4 MiB/s limit -> burst = 0.25s * 4 MiB/s = 1 MiB (well above the old 512 KiB cap!)
        let lim = Arc::new(TokenBucketLimiter::new(4096));
        assert_eq!(
            TokenBucketLimiter::calc_burst(lim.rate_bps()),
            1024.0 * 1024.0
        );
        // 32 MiB/s -> 8 MiB burst; 128 MiB/s -> clamped at 8 MiB
        assert_eq!(
            TokenBucketLimiter::calc_burst(32 * 1024 * 1024),
            8.0 * 1024.0 * 1024.0
        );
        assert_eq!(
            TokenBucketLimiter::calc_burst(128 * 1024 * 1024),
            8.0 * 1024.0 * 1024.0
        );

        // Consume 2 MiB in 64 KiB slices at 4 MiB/s: first 1 MiB uses burst, next 1 MiB takes ~250ms.
        let t0 = Instant::now();
        for _ in 0..32 {
            lim.consume_async(64 * 1024, || false).await;
        }
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(180) && elapsed < Duration::from_millis(700),
            "expected ~250ms pacing for 2 MiB at 4 MiB/s with 1 MiB burst, got {:?}",
            elapsed
        );
    }
}
