//! #13 blast-radius cap over the Account plane (priority 30 only).

/// What the pool should do given the dead ratio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlastVerdict {
    Ok,
    PausePool,
    Escalate,
}

/// Cap on how many account sessions may die before the pool stops.
pub struct BlastRadiusCap {
    pub threshold_pct: u8,
}

impl BlastRadiusCap {
    /// `< threshold` → Ok, `< 2×threshold` → `PausePool`, otherwise Escalate.
    /// Empty pool or no dead sessions → Ok (even with a misconfigured `threshold_pct = 0`).
    #[must_use]
    pub fn check(&self, dead: u32, total: u32) -> BlastVerdict {
        if total == 0 || dead == 0 {
            return BlastVerdict::Ok;
        }
        let pct = u64::from(dead) * 100 / u64::from(total);
        let thr = u64::from(self.threshold_pct);
        if pct < thr {
            BlastVerdict::Ok
        } else if pct < 2 * thr {
            BlastVerdict::PausePool
        } else {
            BlastVerdict::Escalate
        }
    }

    /// Only Account-plane flows count toward the dead ratio; Control/Media (bypass) never do.
    #[must_use]
    pub fn counts_flow(plane: crate::quarantine::Plane) -> bool {
        plane == crate::quarantine::Plane::Account
    }

    /// The cap only ever matches Account-plane rules (priority 30), never 10/20.
    #[must_use]
    pub fn applies_to_priority(priority: u8) -> bool {
        priority == 30
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: BlastRadiusCap = BlastRadiusCap { threshold_pct: 10 };

    #[test]
    fn blast_zero_total_ok() {
        assert_eq!(CAP.check(0, 0), BlastVerdict::Ok);
        assert_eq!(CAP.check(5, 0), BlastVerdict::Ok);
    }

    #[test]
    fn blast_below_threshold_ok() {
        assert_eq!(CAP.check(9, 100), BlastVerdict::Ok);
    }

    #[test]
    fn blast_at_threshold_pauses() {
        assert_eq!(CAP.check(10, 100), BlastVerdict::PausePool);
        assert_eq!(CAP.check(19, 100), BlastVerdict::PausePool);
    }

    #[test]
    fn blast_double_escalates() {
        assert_eq!(CAP.check(20, 100), BlastVerdict::Escalate);
        assert_eq!(CAP.check(100, 100), BlastVerdict::Escalate);
    }

    #[test]
    fn blast_ignores_priority_10_20() {
        assert!(!BlastRadiusCap::applies_to_priority(10));
        assert!(!BlastRadiusCap::applies_to_priority(20));
        assert!(BlastRadiusCap::applies_to_priority(30));
    }

    #[test]
    fn blast_zero_dead_always_ok() {
        let zero = BlastRadiusCap { threshold_pct: 0 };
        assert_eq!(zero.check(0, 100), BlastVerdict::Ok);
        assert_eq!(CAP.check(0, 100), BlastVerdict::Ok);
    }

    #[test]
    fn blast_counts_only_account_flows() {
        use crate::quarantine::Plane;
        assert!(BlastRadiusCap::counts_flow(Plane::Account));
        assert!(!BlastRadiusCap::counts_flow(Plane::Control));
        assert!(!BlastRadiusCap::counts_flow(Plane::Media));
    }
}
