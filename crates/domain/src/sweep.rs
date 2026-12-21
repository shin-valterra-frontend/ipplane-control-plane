//! Tag-based sweep of zombie rules (#16). Only rules tagged `ipplane-*` may ever be removed.

/// Tag prefix that marks a rule as owned by IppLane.
pub const TAG_PREFIX: &str = "ipplane-";
