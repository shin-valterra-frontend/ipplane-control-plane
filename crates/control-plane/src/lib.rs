#![forbid(unsafe_code)]
#![warn(clippy::missing_errors_doc)]
//! `ipplane-control-plane`: intent, reconciler skeleton, capability lease and coalescing.

pub mod accounts_edit;
pub mod atomic_file;
pub mod autoon;
pub mod capability;
pub mod cli;
pub mod coalesce;
pub mod fleet;
pub mod geo;
pub mod geo_probe;
pub mod harvest;
pub mod intent;
pub mod leak_guard;
pub mod local_proxy;
pub mod policy;
pub mod policy_loader;
pub mod pool_ops;
pub mod pools;
pub mod pools_edit;
pub mod reconciler;
