//! Shared domain signals and error types (F2/F3/F4 vocabulary).

use std::time::Duration;

/// Network-health signal emitted by probes. F2: `Throttle` (HTTP 429) is never `NetFail`.
#[derive(Debug, Clone, PartialEq)]
pub enum Signal {
    /// Challenge confirmed by quorum (F3).
    HardChallenge { tier_hits: u8, quorum: Quorum },
    /// Single-source or uncertain challenge evidence; observe only.
    SoftChallenge { reason: SoftReason },
    /// Rate limited (HTTP 429 etc.): brake, never fail over.
    Throttle {
        retry_after: Option<Duration>,
        hit_count: u32,
    },
    /// Transport-level failure.
    NetFail { kind: NetFailKind },
    /// Nothing wrong.
    Healthy,
}

/// Kind of transport failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetFailKind {
    Timeout,
    TcpReset,
    Unreachable,
    Server5xx,
}

/// Why a challenge is only soft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftReason {
    SingleSource,
    UncertainPattern,
}

/// Which quorum confirmed a hard challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quorum {
    Webhook,
    TwoOfThree,
}

/// Errors from region/ASN flip guards (F4).
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum FlipError {
    #[error("account is IMMUTABLE_ISLAND (locked_region=true)")]
    ImmutableIsland,
    #[error("cross-region flip forbidden")]
    CrossRegion,
    #[error("same ASN flip forbidden")]
    SameAsn,
}

/// General domain error for I/O-adjacent operations (journal, loaders).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("io error: {0}")]
    Io(String),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("journal corrupt at byte offset {offset}")]
    Corrupt { offset: u64 },
}

impl From<std::io::Error> for DomainError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
