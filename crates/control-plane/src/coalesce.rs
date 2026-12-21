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

/// Stateful coalescer: emits only after `window_ms` of quiet since the last push.
pub struct Coalescer {
    window_ms: u64,
    gen: u64,
    pending: Option<(bool, u64)>,
}

impl Coalescer {
    /// New coalescer (policy: 200ms).
    #[must_use]
    pub fn new(window_ms: u64) -> Self {
        Self {
            window_ms,
            gen: 0,
            pending: None,
        }
    }

    /// Queue an action; returns its generation.
    pub fn push(&mut self, on: bool, now_ms: u64) -> u64 {
        self.gen += 1;
        self.pending = Some((on, now_ms));
        self.gen
    }

    /// The settled `(action, generation)` once the window has passed, at most once per burst.
    pub fn poll(&mut self, now_ms: u64) -> Option<(bool, u64)> {
        match self.pending {
            Some((on, at)) if now_ms.saturating_sub(at) >= self.window_ms => {
                self.pending = None;
                Some((on, self.gen))
            }
            _ => None,
        }
    }
}
