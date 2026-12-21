#![forbid(unsafe_code)]
#![warn(clippy::missing_errors_doc)]
//! `ipplane-ui`: UI-side state (no dependency on domain/platform/proxy-adapters).

pub mod ipc;
pub mod state;
