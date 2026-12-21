//! #14 Canary Batch Guard: throttle hits on the 5% canary brake the 95% main batch.

use std::collections::VecDeque;

/// `[canary]` section of `policy.toml` (defaults mirror the file).
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryPolicy {
    pub hits_1_brake: f64,
    pub hits_1_window_secs: u64,
    pub hits_2_brake: f64,
    pub hits_2_window_secs: u64,
    pub hits_3_brake: f64,
    pub hits_3_window_secs: u64,
    pub recovery_step: f64,
    pub recovery_interval_secs: u64,
}

impl Default for CanaryPolicy {
    fn default() -> Self {
        Self {
            hits_1_brake: 0.7,
            hits_1_window_secs: 30,
            hits_2_brake: 0.5,
            hits_2_window_secs: 60,
            hits_3_brake: 0.3,
            hits_3_window_secs: 120,
            recovery_step: 0.1,
            recovery_interval_secs: 60,
        }
    }
}

/// Kind of throttle evidence seen on the canary.
#[derive(Debug, Clone, Copy)]
pub enum ThrottleHit {
    Http429,
    LatencySpike,
    ErrorRate,
}

/// Brake multiplier (0..=1) applied to the main batch.
pub struct CanaryGuard {
    policy: CanaryPolicy,
    hits: VecDeque<u64>,
    brake: f64,
    last_event_ms: u64,
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

impl CanaryGuard {
    /// New guard with no brake applied.
    #[must_use]
    pub fn new(policy: CanaryPolicy) -> Self {
        Self {
            policy,
            hits: VecDeque::new(),
            brake: 1.0,
            last_event_ms: 0,
        }
    }

    fn hits_within(&self, now_ms: u64, secs: u64) -> usize {
        let from = now_ms.saturating_sub(secs * 1_000);
        self.hits
            .iter()
            .filter(|&&t| t >= from && t <= now_ms)
            .count()
    }

    /// Record a throttle hit; the brake only ever tightens here.
    pub fn record_hit(&mut self, _kind: ThrottleHit, now_ms: u64) {
        let p = &self.policy;
        let keep_from = now_ms.saturating_sub(p.hits_3_window_secs * 1_000);
        self.hits.push_back(now_ms);
        self.hits.retain(|&t| t >= keep_from);
        let target = if self.hits_within(now_ms, p.hits_3_window_secs) >= 3 {
            p.hits_3_brake
        } else if self.hits_within(now_ms, p.hits_2_window_secs) >= 2 {
            p.hits_2_brake
        } else {
            p.hits_1_brake
        };
        self.brake = round1(self.brake.min(target));
        self.last_event_ms = now_ms;
    }

    /// Current brake multiplier.
    #[must_use]
    pub fn current_brake(&self) -> f64 {
        self.brake
    }

    /// Loosen the brake by `recovery_step` per full `recovery_interval_secs` without hits, up to 1.0.
    pub fn maybe_recover(&mut self, now_ms: u64) {
        let interval = self.policy.recovery_interval_secs * 1_000;
        while self.brake < 1.0 && now_ms.saturating_sub(self.last_event_ms) >= interval {
            self.brake = round1((self.brake + self.policy.recovery_step).min(1.0));
            self.last_event_ms += interval;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct File {
        canary: CanaryPolicy,
    }

    #[test]
    fn policy_defaults_match_policy_toml() {
        let f: File = toml::from_str(include_str!("../../../policy.toml")).unwrap();
        assert_eq!(f.canary, CanaryPolicy::default());
    }
}
