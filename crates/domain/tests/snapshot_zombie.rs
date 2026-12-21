//! #16: content-addressed snapshot + tag-diff sweep of zombie rules.

use ipplane_domain::snapshot::{RuleDescriptor, Snapshot, SnapshotStore};
use ipplane_domain::sweep::{find_zombies, sweep_by_tag};
use proptest::prelude::*;

fn r(id: &str, tag: &str) -> RuleDescriptor {
    RuleDescriptor {
        id: id.into(),
        tag: tag.into(),
    }
}

fn snap(rules: &[RuleDescriptor]) -> Snapshot {
    let mut s = Snapshot {
        version: 1,
        hash: [0; 32],
        rules: rules.to_vec(),
    };
    s.hash = SnapshotStore.compute_hash(&s);
    s
}

fn baseline() -> Vec<RuleDescriptor> {
    vec![
        r("f1", "ipplane-ctl-tailscale"),
        r("f2", "ipplane-media-srt"),
    ]
}

#[test]
fn zombie_changes_hash() {
    let base = snap(&baseline());
    let mut live = baseline();
    live.push(r("z1", "ipplane-acct-old"));
    assert_ne!(snap(&live).hash, base.hash);
    assert_eq!(
        SnapshotStore
            .diff_against_baseline(&snap(&live).hash, &base.hash)
            .len(),
        1
    );
}

#[test]
fn sweep_removes_only_ipplane_zombies() {
    let mut live = baseline();
    live.push(r("z1", "ipplane-acct-old"));
    live.push(r("os1", "windows-defender"));
    let removed = sweep_by_tag(&mut live, &baseline());
    assert_eq!(removed, vec!["z1".to_string()]);
    assert!(live.iter().any(|x| x.id == "os1"));
}

#[test]
fn foreign_rule_never_swept() {
    let mut live = vec![r("os1", "windows-defender"), r("os2", "IPPLANE-upper")];
    assert!(find_zombies(&live, &[]).is_empty());
    assert!(sweep_by_tag(&mut live, &[]).is_empty());
    assert_eq!(live.len(), 2);
}

#[test]
fn hash_restored_after_sweep() {
    let base = snap(&baseline());
    let mut live = baseline();
    live.push(r("z1", "ipplane-acct-old"));
    sweep_by_tag(&mut live, &baseline());
    assert_eq!(snap(&live).hash, base.hash);
    assert!(SnapshotStore
        .diff_against_baseline(&snap(&live).hash, &base.hash)
        .is_empty());
}

#[test]
fn hash_is_order_independent() {
    let mut rev = baseline();
    rev.reverse();
    assert_eq!(snap(&rev).hash, snap(&baseline()).hash);
}

#[test]
fn version_changes_hash() {
    let mut s = snap(&baseline());
    let h1 = s.hash;
    s.version = 2;
    assert_ne!(SnapshotStore.compute_hash(&s), h1);
}

proptest! {
    #[test]
    fn sweep_never_removes_foreign(tags in proptest::collection::vec("[a-z]{1,8}-[a-z]{1,8}", 0..20)) {
        let mut live: Vec<_> = tags.iter().enumerate().map(|(i, t)| r(&format!("id{i}"), t)).collect();
        let foreign_before = live.iter().filter(|x| !x.tag.starts_with("ipplane-")).count();
        sweep_by_tag(&mut live, &[]);
        prop_assert_eq!(live.len(), foreign_before);
        prop_assert!(live.iter().all(|x| !x.tag.starts_with("ipplane-")));
    }
}
