//! #18 coalescing: rapid ON/OFF toggles inside a 200ms window collapse into the last one.

/// Stateless coalescing of a burst.
pub struct CoalesceWindow {
    pub window_ms: u64,
}

impl CoalesceWindow {
    /// Last action wins, tagged with the newest generation. An empty burst means OFF.
    #[must_use]
    pub fn coalesce(&self, actions: &[bool], latest_gen: u64) -> (bool, u64) {
        (actions.last().copied().unwrap_or(false), latest_gen)
    }
}

/// Stateful coalescer: emits after `window_ms` of quiet since the last push, or once a burst
/// has lasted `max_latency_ms` (so continuous toggling cannot starve the output).
pub struct Coalescer {
    window_ms: u64,
    max_latency_ms: u64,
    gen: u64,
    /// `(action, last_push_ms, first_push_ms)` of the open burst.
    pending: Option<(bool, u64, u64)>,
}

impl Coalescer {
    /// New coalescer (policy: 200ms); max latency defaults to 5 × window.
    #[must_use]
    pub fn new(window_ms: u64) -> Self {
        Self {
            window_ms,
            max_latency_ms: window_ms.saturating_mul(5),
            gen: 0,
            pending: None,
        }
    }

    /// Override the burst latency cap; values below the window are raised to the window so a
    /// burst is never flushed sooner than the 200ms coalescing guarantee.
    #[must_use]
    pub fn with_max_latency(mut self, max_latency_ms: u64) -> Self {
        self.max_latency_ms = max_latency_ms.max(self.window_ms);
        self
    }

    /// Longest a burst may stay unflushed.
    #[must_use]
    pub fn max_latency_ms(&self) -> u64 {
        self.max_latency_ms
    }

    /// Queue an action; returns its generation.
    pub fn push(&mut self, on: bool, now_ms: u64) -> u64 {
        self.gen += 1;
        let first = self.pending.map_or(now_ms, |(_, _, first)| first);
        self.pending = Some((on, now_ms, first));
        self.gen
    }

    /// The settled `(action, generation)` once the burst is quiet or too old, at most once per burst.
    pub fn poll(&mut self, now_ms: u64) -> Option<(bool, u64)> {
        match self.pending {
            Some((on, last, first))
                if now_ms.saturating_sub(last) >= self.window_ms
                    || now_ms.saturating_sub(first) >= self.max_latency_ms =>
            {
                self.pending = None;
                Some((on, self.gen))
            }
            _ => None,
        }
    }
}
