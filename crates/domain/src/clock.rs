//! Time source abstraction so every time-based guard is deterministic under test.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Source of wall-clock time in Unix milliseconds.
pub trait Clock: Send + Sync {
    /// Current time in milliseconds since the Unix epoch.
    fn now_unix_ms(&self) -> u64;
}

/// Real system clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// Clock anchored to the wall time at creation and advanced by a monotonic timer, so a
/// backwards or forwards system-time change cannot stretch or collapse a lease.
pub struct MonotonicClock {
    base_ms: u64,
    start: std::time::Instant,
}

impl MonotonicClock {
    /// Anchor to the current wall time.
    #[must_use]
    pub fn new() -> Self {
        Self {
            base_ms: SystemClock.now_unix_ms(),
            start: std::time::Instant::now(),
        }
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    fn now_unix_ms(&self) -> u64 {
        self.base_ms
            .saturating_add(u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX))
    }
}

/// Test clock; clones share the same time.
#[derive(Clone, Default)]
pub struct ManualClock(pub Arc<AtomicU64>);

impl ManualClock {
    /// Create a clock starting at `ms`.
    #[must_use]
    pub fn new(ms: u64) -> Self {
        Self(Arc::new(AtomicU64::new(ms)))
    }
    /// Set the absolute time.
    pub fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }
    /// Move time forward by `ms`.
    pub fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_clock_after_2020() {
        assert!(SystemClock.now_unix_ms() > 1_577_836_800_000);
    }

    #[test]
    fn monotonic_clock_tracks_wall_time_at_start_and_never_goes_back() {
        let c = MonotonicClock::new();
        let wall = SystemClock.now_unix_ms();
        let a = c.now_unix_ms();
        assert!(a.abs_diff(wall) < 5_000, "starts near wall time");
        let mut prev = a;
        for _ in 0..1_000 {
            let n = c.now_unix_ms();
            assert!(n >= prev);
            prev = n;
        }
    }

    #[test]
    fn manual_clock_set_and_advance() {
        let c = ManualClock::new(1_000);
        assert_eq!(c.now_unix_ms(), 1_000);
        c.advance(250);
        assert_eq!(c.now_unix_ms(), 1_250);
        c.set(5);
        assert_eq!(c.now_unix_ms(), 5);
    }

    #[test]
    fn manual_clock_clones_share_time() {
        let a = ManualClock::new(0);
        let b = a.clone();
        a.advance(3_000);
        assert_eq!(b.now_unix_ms(), 3_000);
    }
}
