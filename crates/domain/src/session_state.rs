//! Session lifecycle (8 states, D-003).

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
