#![forbid(unsafe_code)]
#![warn(clippy::missing_errors_doc)]
//! `ipplane-domain`: pure decision logic for IppLane Wave 1 (no I/O backends, no internal deps).

pub mod accounts_loader;
pub mod asn_cache;
pub mod blast;
pub mod canary;
pub mod challenge;
pub mod clock;
pub mod error;
pub mod geo_pools;
pub mod health;
pub mod journal;
pub mod killswitch;
pub mod lease;
pub mod prewarm;
pub mod probation;
pub mod profile;
pub mod proxy_pool;
pub mod quarantine;
pub mod queue;
pub mod session_state;
pub mod snapshot;
pub mod sweep;
