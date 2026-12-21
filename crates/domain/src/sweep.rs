//! Tag-based sweep of zombie rules (#16). Only rules tagged `ipplane-*` may ever be removed.

/// Tag prefix that marks a rule as owned by IppLane.
pub const TAG_PREFIX: &str = "ipplane-";

use crate::snapshot::RuleDescriptor;

/// Live rules owned by IppLane (`ipplane-*` tag) whose id is absent from the baseline.
#[must_use]
pub fn find_zombies(live: &[RuleDescriptor], baseline: &[RuleDescriptor]) -> Vec<RuleDescriptor> {
    live.iter()
        .filter(|r| r.tag.starts_with(TAG_PREFIX) && !baseline.iter().any(|b| b.id == r.id))
        .cloned()
        .collect()
}

/// Remove zombies from `live` in place and return their ids. Rules without the
/// `ipplane-` tag are never touched.
pub fn sweep_by_tag(live: &mut Vec<RuleDescriptor>, baseline: &[RuleDescriptor]) -> Vec<String> {
    let zombies: Vec<String> = find_zombies(live, baseline)
        .into_iter()
        .map(|r| r.id)
        .collect();
    live.retain(|r| !(r.tag.starts_with(TAG_PREFIX) && zombies.contains(&r.id)));
    zombies
}
