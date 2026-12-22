//! #15 Proof-of-Clean probation: how a quarantined/failed-over account earns its way back.
//!
//! The account re-enters at the first ramp stage and advances only after `min_clean_checks`
//! consecutive clean checks spanning at least `min_duration_ms` in that stage. A throttle restarts
//! the current stage (F2: 429 is not a failure, but it is not clean proof either); a dirty check
//! (challenge, net failure, snapshot drift) sends the account back to the first stage.
use crate::profile::Profile;

/// Result of one health check during probation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckResult {
    Clean,
    /// Rate limited (F2: not a failure, but not clean proof either).
    Throttled,
    /// Challenge, network failure or snapshot drift.
    Dirty,
}

/// What a recorded check changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbationEvent {
    None,
    Advanced {
        to_pct: u8,
    },
    /// Throttled: the current stage's clock and streak restarted; the stage is kept.
    StageRestarted,
    /// Dirty: back to the first stage.
    Reset,
    Passed,
}

/// Invalid probation configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid probation config: {0}")]
pub struct ProbationError(pub String);

/// Probation tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbationConfig {
    pub min_clean_checks: u32,
    pub min_duration_ms: u64,
    /// Concurrency ramp in percent: strictly ascending, ending at 100.
    pub stages: Vec<u8>,
}

impl ProbationConfig {
    /// Take the ramp from a profile.
    #[must_use]
    pub fn from_profile(profile: &Profile, min_clean_checks: u32, min_duration_ms: u64) -> Self {
        Self {
            min_clean_checks,
            min_duration_ms,
            stages: profile.probation_stages.clone(),
        }
    }

    /// Check the ramp and the clean-check count.
    ///
    /// # Errors
    /// [`ProbationError`] for zero clean checks or a ramp that is empty, not strictly ascending,
    /// starts at 0, or does not end at 100.
    pub fn validate(&self) -> Result<(), ProbationError> {
        let st = &self.stages;
        if self.min_clean_checks == 0 {
            return Err(ProbationError("min_clean_checks must be at least 1".into()));
        }
        if st.is_empty()
            || !st.windows(2).all(|w| w[0] < w[1])
            || st[0] == 0
            || st[st.len() - 1] != 100
        {
            return Err(ProbationError(
                "stages must ascend strictly from >0 and end at 100".into(),
            ));
        }
        Ok(())
    }
}

/// One account's probation run. Create a new one for every quarantine.
#[derive(Debug, Clone)]
pub struct Probation {
    cfg: ProbationConfig,
    stage: usize,
    streak: u32,
    stage_start_ms: u64,
    passed: bool,
}

impl Probation {
    /// Start at the first stage at `now_ms`.
    #[must_use]
    pub fn new(cfg: ProbationConfig, now_ms: u64) -> Self {
        Self {
            cfg,
            stage: 0,
            streak: 0,
            stage_start_ms: now_ms,
            passed: false,
        }
    }

    /// Record one check taken at `now_ms`.
    pub fn record(&mut self, result: CheckResult, now_ms: u64) -> ProbationEvent {
        if self.passed {
            return ProbationEvent::None;
        }
        match result {
            CheckResult::Dirty => {
                self.stage = 0;
                self.streak = 0;
                self.stage_start_ms = now_ms;
                ProbationEvent::Reset
            }
            CheckResult::Throttled => {
                self.streak = 0;
                self.stage_start_ms = now_ms;
                ProbationEvent::StageRestarted
            }
            CheckResult::Clean => {
                self.streak += 1;
                let long_enough =
                    now_ms.saturating_sub(self.stage_start_ms) >= self.cfg.min_duration_ms;
                if self.streak < self.cfg.min_clean_checks || !long_enough {
                    return ProbationEvent::None;
                }
                self.streak = 0;
                self.stage_start_ms = now_ms;
                if self.stage + 1 >= self.cfg.stages.len() {
                    self.passed = true;
                    ProbationEvent::Passed
                } else {
                    self.stage += 1;
                    ProbationEvent::Advanced {
                        to_pct: self.cfg.stages[self.stage],
                    }
                }
            }
        }
    }

    /// Share of the profile's concurrency the account may use right now.
    #[must_use]
    pub fn concurrency_pct(&self) -> u8 {
        if self.passed {
            100
        } else {
            self.cfg.stages[self.stage]
        }
    }

    /// `base` scaled by the current stage; at least 1 while `base > 0`.
    #[must_use]
    pub fn effective_concurrency(&self, base: u32) -> u32 {
        if base == 0 {
            0
        } else {
            (base * u32::from(self.concurrency_pct()) / 100).max(1)
        }
    }

    /// Whether the account has fully earned its way back.
    #[must_use]
    pub fn is_passed(&self) -> bool {
        self.passed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ProbationConfig {
        ProbationConfig {
            min_clean_checks: 3,
            min_duration_ms: 60_000,
            stages: vec![25, 50, 100],
        }
    }

    /// Three clean checks at 0s, 30s, 60s complete a stage that started at 0.
    fn pass_stage(p: &mut Probation, start: u64) -> ProbationEvent {
        p.record(CheckResult::Clean, start);
        p.record(CheckResult::Clean, start + 30_000);
        p.record(CheckResult::Clean, start + 60_000)
    }

    #[test]
    fn starts_at_first_stage() {
        let p = Probation::new(cfg(), 0);
        assert_eq!(p.concurrency_pct(), 25);
        assert!(!p.is_passed());
    }

    #[test]
    fn ramps_25_50_100_then_passes() {
        let mut p = Probation::new(cfg(), 0);
        assert_eq!(
            pass_stage(&mut p, 0),
            ProbationEvent::Advanced { to_pct: 50 }
        );
        assert_eq!(p.concurrency_pct(), 50);
        assert_eq!(
            pass_stage(&mut p, 60_000),
            ProbationEvent::Advanced { to_pct: 100 }
        );
        assert_eq!(pass_stage(&mut p, 120_000), ProbationEvent::Passed);
        assert!(p.is_passed());
        assert_eq!(p.concurrency_pct(), 100);
    }

    #[test]
    fn enough_checks_but_too_short_does_not_advance() {
        let mut p = Probation::new(cfg(), 0);
        p.record(CheckResult::Clean, 0);
        p.record(CheckResult::Clean, 10_000);
        assert_eq!(p.record(CheckResult::Clean, 20_000), ProbationEvent::None);
        assert_eq!(p.concurrency_pct(), 25);
        assert_eq!(
            p.record(CheckResult::Clean, 60_000),
            ProbationEvent::Advanced { to_pct: 50 }
        );
    }

    #[test]
    fn throttle_restarts_the_current_stage_only() {
        let mut p = Probation::new(cfg(), 0);
        pass_stage(&mut p, 0);
        assert_eq!(p.concurrency_pct(), 50);
        p.record(CheckResult::Clean, 61_000);
        assert_eq!(
            p.record(CheckResult::Throttled, 62_000),
            ProbationEvent::StageRestarted
        );
        assert_eq!(p.concurrency_pct(), 50, "throttle never demotes");
        // the stage clock restarted at 62s: 3 clean checks spanning 60s are needed again
        p.record(CheckResult::Clean, 63_000);
        p.record(CheckResult::Clean, 100_000);
        assert_eq!(
            p.record(CheckResult::Clean, 122_000),
            ProbationEvent::Advanced { to_pct: 100 }
        );
    }

    #[test]
    fn dirty_check_resets_to_first_stage() {
        let mut p = Probation::new(cfg(), 0);
        pass_stage(&mut p, 0);
        assert_eq!(p.record(CheckResult::Dirty, 70_000), ProbationEvent::Reset);
        assert_eq!(p.concurrency_pct(), 25);
    }

    #[test]
    fn passed_probation_ignores_later_results() {
        let mut p = Probation::new(cfg(), 0);
        pass_stage(&mut p, 0);
        pass_stage(&mut p, 60_000);
        pass_stage(&mut p, 120_000);
        assert_eq!(p.record(CheckResult::Dirty, 200_000), ProbationEvent::None);
        assert!(p.is_passed(), "a new quarantine starts a new Probation");
    }

    #[test]
    fn effective_concurrency_scales_with_stage_and_never_below_one() {
        let p = Probation::new(cfg(), 0);
        assert_eq!(p.effective_concurrency(8), 2);
        assert_eq!(p.effective_concurrency(2), 1);
        assert_eq!(p.effective_concurrency(0), 0);
    }

    #[test]
    fn config_validation() {
        assert_eq!(cfg().validate(), Ok(()));
        let bad = |f: fn(&mut ProbationConfig)| {
            let mut c = cfg();
            f(&mut c);
            c.validate().is_err()
        };
        assert!(bad(|c| c.min_clean_checks = 0));
        assert!(bad(|c| c.stages = vec![]));
        assert!(bad(|c| c.stages = vec![50, 25, 100]));
        assert!(bad(|c| c.stages = vec![25, 50]));
    }

    #[test]
    fn config_from_profile_uses_its_stages() {
        use crate::profile::{KillMode, Profile};
        let prof = Profile {
            canary_pct: 5,
            blast_threshold_pct: 10,
            concurrency_base: 8,
            killswitch: KillMode::Lane,
            prewarm: true,
            probation_stages: vec![10, 100],
        };
        let c = ProbationConfig::from_profile(&prof, 5, 120_000);
        assert_eq!(
            (c.min_clean_checks, c.min_duration_ms, c.stages.clone()),
            (5, 120_000, vec![10, 100])
        );
    }
}
