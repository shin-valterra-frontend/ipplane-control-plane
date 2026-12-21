//! Session lifecycle (8 states, D-003).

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
