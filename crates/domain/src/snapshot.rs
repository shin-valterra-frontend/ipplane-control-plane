//! #16 Hash Rule Snapshot: content-addressed snapshot of IppLane-owned filter rules.

use sha2::{Digest, Sha256};

/// One filter rule as enumerated from the platform backend.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuleDescriptor {
    pub id: String,
    pub tag: String,
}

/// DNS leak-guard policy captured with a snapshot.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DnsPolicy {
    pub block_udp_53: bool,
    pub block_ipv6: bool,
}

/// A versioned set of rules and its content hash.
pub struct Snapshot {
    pub version: u64,
    pub hash: [u8; 32],
    pub rules: Vec<RuleDescriptor>,
}

/// Computes and compares snapshot hashes.
pub struct SnapshotStore;

impl SnapshotStore {
    /// SHA-256 over `version` (LE) then each rule sorted by id as `id \0 tag \n`.
    /// Rule order does not affect the hash; the stored `hash` field is ignored.
    #[must_use]
    pub fn compute_hash(&self, s: &Snapshot) -> [u8; 32] {
        let mut rules: Vec<&RuleDescriptor> = s.rules.iter().collect();
        rules.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.tag.cmp(&b.tag)));
        let mut h = Sha256::new();
        h.update(s.version.to_le_bytes());
        for r in rules {
            h.update(r.id.as_bytes());
            h.update([0]);
            h.update(r.tag.as_bytes());
            h.update([b'\n']);
        }
        h.finalize().into()
    }

    /// Empty when the hashes match, otherwise one line naming both hashes.
    #[must_use]
    pub fn diff_against_baseline(&self, cur: &[u8; 32], baseline: &[u8; 32]) -> Vec<String> {
        if cur == baseline {
            Vec::new()
        } else {
            vec![format!(
                "hash mismatch: cur={} baseline={}",
                hex::encode(cur),
                hex::encode(baseline)
            )]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_equal_is_empty() {
        assert!(SnapshotStore
            .diff_against_baseline(&[7; 32], &[7; 32])
            .is_empty());
    }

    #[test]
    fn diff_mismatch_mentions_both() {
        let d = SnapshotStore.diff_against_baseline(&[1; 32], &[2; 32]);
        assert_eq!(d.len(), 1);
        assert!(d[0].contains(&"01".repeat(32)) && d[0].contains(&"02".repeat(32)));
    }
}
