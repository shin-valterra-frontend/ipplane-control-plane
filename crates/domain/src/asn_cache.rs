//! #14 ASN isolator: an ASN that keeps throttling is isolated so it cannot drag other ASNs down.

use std::collections::{HashMap, VecDeque};

use crate::accounts_loader::Asn;

/// Sliding-window throttle counter per ASN.
pub struct AsnIsolator {
    threshold: u32,
    window_ms: u64,
    hits: HashMap<Asn, VecDeque<u64>>,
}

impl AsnIsolator {
    /// Isolate an ASN after `threshold` throttles within `window_ms`.
    #[must_use]
    pub fn new(threshold: u32, window_ms: u64) -> Self {
        Self {
            threshold,
            window_ms,
            hits: HashMap::new(),
        }
    }

    /// Record one throttle on `asn`.
    pub fn record_throttle(&mut self, asn: Asn, now_ms: u64) {
        let from = now_ms.saturating_sub(self.window_ms);
        let q = self.hits.entry(asn).or_default();
        q.push_back(now_ms);
        q.retain(|&t| t >= from);
    }

    /// Whether `asn` currently has `threshold` or more throttles inside the window.
    #[must_use]
    pub fn is_isolated(&self, asn: Asn, now_ms: u64) -> bool {
        let from = now_ms.saturating_sub(self.window_ms);
        self.hits.get(&asn).is_some_and(|q| {
            u32::try_from(q.iter().filter(|&&t| t >= from && t <= now_ms).count())
                .unwrap_or(u32::MAX)
                >= self.threshold
        })
    }
}
