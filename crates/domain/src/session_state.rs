//! Session lifecycle (8 states, D-003).

use crate::accounts_loader::Account;
use crate::error::Signal;

/// Lifecycle state of one account session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    Planning,
    Applying,
    Verifying,
    Active,
    Failover,
    Quarantined,
    RolledBack,
}

/// React to a probe signal. F2: `Throttle` never changes state (brake handles it);
/// only `NetFail` on an active session fails over; a hard challenge quarantines.
#[must_use]
pub fn next_state(cur: SessionState, signal: &Signal) -> SessionState {
    use SessionState as S;
    match signal {
        Signal::NetFail { .. } if cur == S::Active => S::Failover,
        Signal::HardChallenge { .. } if matches!(cur, S::Active | S::Verifying | S::Failover) => {
            S::Quarantined
        }
        _ => cur,
    }
}

/// [`next_state`] with account context. F4: an `IMMUTABLE_ISLAND` account never fails over
/// (failover would move its egress); it is quarantined in place instead.
#[must_use]
pub fn next_state_for(account: &Account, cur: SessionState, signal: &Signal) -> SessionState {
    match next_state(cur, signal) {
        SessionState::Failover if account.locked_region => SessionState::Quarantined,
        s => s,
    }
}

/// Allowed lifecycle edges (D-003).
#[must_use]
pub fn can_transition(from: SessionState, to: SessionState) -> bool {
    use SessionState as S;
    matches!(
        (from, to),
        (S::Idle, S::Planning)
            | (S::Planning, S::Applying | S::Idle)
            | (S::Applying, S::Verifying | S::RolledBack)
            | (S::Verifying, S::Active | S::RolledBack | S::Quarantined)
            | (S::Active, S::Failover | S::Quarantined | S::Idle)
            | (S::Failover, S::Active | S::Quarantined | S::RolledBack)
            | (S::Quarantined | S::RolledBack, S::Idle)
            | (S::Quarantined, S::RolledBack)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use SessionState as S;

    #[test]
    fn lifecycle_happy_path() {
        let path = [
            S::Idle,
            S::Planning,
            S::Applying,
            S::Verifying,
            S::Active,
            S::Idle,
        ];
        assert!(path.windows(2).all(|w| can_transition(w[0], w[1])));
        assert!(!can_transition(S::Idle, S::Active));
    }

    #[test]
    fn quarantined_only_to_rolledback_or_idle() {
        let all = [
            S::Idle,
            S::Planning,
            S::Applying,
            S::Verifying,
            S::Active,
            S::Failover,
            S::Quarantined,
            S::RolledBack,
        ];
        let allowed: Vec<_> = all
            .iter()
            .filter(|&&t| can_transition(S::Quarantined, t))
            .collect();
        assert_eq!(allowed, vec![&S::Idle, &S::RolledBack]);
    }
}
