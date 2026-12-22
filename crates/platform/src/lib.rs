#![warn(clippy::missing_errors_doc)]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(windows, deny(unsafe_code))]
//! `ipplane-platform`: OS backend trait. `unsafe` is only permitted under `win/` with `// SAFETY:`.

pub mod pf;
pub mod win;

use ipplane_domain::snapshot::{RuleDescriptor, Snapshot, SnapshotStore};
use parking_lot::Mutex;

/// OS filter backend (WFP on Windows).
pub trait PlatformBackend: Send + Sync {
    /// # Errors
    /// Trả lỗi nếu không liệt kê được rule theo prefix.
    fn enumerate_tagged(&self, prefix: &str) -> Result<Vec<RuleDescriptor>, String>;
    /// # Errors
    /// Trả lỗi nếu không xác minh được baseline hash.
    fn verify_clean(&self, baseline_hash: [u8; 32]) -> Result<bool, String>;
}

/// In-memory backend for tests and the Wave 1 diagnostic CLI (snapshot version 0).
pub struct InMemoryBackend {
    rules: Mutex<Vec<RuleDescriptor>>,
}

impl InMemoryBackend {
    /// Backend holding `rules`.
    #[must_use]
    pub fn new(rules: Vec<RuleDescriptor>) -> Self {
        Self {
            rules: Mutex::new(rules),
        }
    }

    /// Add a rule (simulates a rule created outside the reconciler).
    pub fn push(&self, rule: RuleDescriptor) {
        self.rules.lock().push(rule);
    }

    /// Current rules.
    #[must_use]
    pub fn rules(&self) -> Vec<RuleDescriptor> {
        self.rules.lock().clone()
    }
}

impl PlatformBackend for InMemoryBackend {
    fn enumerate_tagged(&self, prefix: &str) -> Result<Vec<RuleDescriptor>, String> {
        Ok(self
            .rules
            .lock()
            .iter()
            .filter(|r| r.tag.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn verify_clean(&self, baseline_hash: [u8; 32]) -> Result<bool, String> {
        let snap = Snapshot {
            version: 0,
            hash: [0; 32],
            rules: self.rules(),
        };
        Ok(SnapshotStore.compute_hash(&snap) == baseline_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipplane_domain::snapshot::{RuleDescriptor, Snapshot, SnapshotStore};

    fn rule(id: &str, tag: &str) -> RuleDescriptor {
        RuleDescriptor {
            id: id.into(),
            tag: tag.into(),
        }
    }

    #[test]
    fn in_memory_enumerate_by_prefix() {
        let b = InMemoryBackend::new(vec![rule("a", "ipplane-acct-1"), rule("b", "other")]);
        let got = b.enumerate_tagged("ipplane-").unwrap();
        assert_eq!(got, vec![rule("a", "ipplane-acct-1")]);
    }

    #[test]
    fn verify_clean_matches_baseline() {
        let rules = vec![rule("a", "ipplane-acct-1")];
        let base = SnapshotStore.compute_hash(&Snapshot {
            version: 0,
            hash: [0; 32],
            rules: rules.clone(),
        });
        let b = InMemoryBackend::new(rules);
        assert!(b.verify_clean(base).unwrap());
        b.push(rule("z", "ipplane-acct-zombie"));
        assert!(!b.verify_clean(base).unwrap());
    }
}
