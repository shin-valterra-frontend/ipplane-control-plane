//! F1: one-way crate DAG, no unsafe in pure crates, and the exact Option A file tree.

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn deps(krate: &str) -> Vec<String> {
    let text =
        std::fs::read_to_string(root().join("crates").join(krate).join("Cargo.toml")).unwrap();
    let v: toml::Table = toml::from_str(&text).unwrap();
    ["dependencies", "dev-dependencies", "build-dependencies"]
        .iter()
        .filter_map(|s| v.get(*s).and_then(|t| t.as_table()))
        .flat_map(|t| t.keys().cloned())
        .collect()
}

#[test]
fn domain_has_no_internal_deps() {
    let d = deps("domain");
    assert!(!d.is_empty());
    assert!(d.iter().all(|k| !k.starts_with("ipplane-")), "{d:?}");
}

#[test]
fn domain_has_no_windows_or_tokio() {
    let d = deps("domain");
    for bad in ["windows", "windows-sys", "tokio"] {
        assert!(!d.iter().any(|k| k == bad), "domain depends on {bad}");
    }
}

#[test]
fn domain_dev_deps_include_toml() {
    let text = std::fs::read_to_string(root().join("crates/domain/Cargo.toml")).unwrap();
    let v: toml::Table = toml::from_str(&text).unwrap();
    assert!(v["dev-dependencies"]
        .as_table()
        .unwrap()
        .contains_key("toml"));
}

#[test]
fn platform_has_no_tokio() {
    assert!(!deps("platform").iter().any(|k| k == "tokio"));
}

#[test]
fn ui_has_no_forbidden_deps() {
    let d = deps("ui");
    for bad in [
        "ipplane-domain",
        "ipplane-platform",
        "ipplane-proxy-adapters",
    ] {
        assert!(!d.iter().any(|k| k == bad), "ui depends on {bad}");
    }
}

#[test]
fn pure_crates_forbid_unsafe() {
    for c in ["domain", "control-plane", "ui", "proxy-adapters"] {
        let lib =
            std::fs::read_to_string(root().join("crates").join(c).join("src/lib.rs")).unwrap();
        assert!(lib.starts_with("#![forbid(unsafe_code)]"), "{c}");
    }
}

#[test]
fn domain_src_never_imports_other_crates() {
    for e in std::fs::read_dir(root().join("crates/domain/src")).unwrap() {
        let p = e.unwrap().path();
        let s = std::fs::read_to_string(&p).unwrap();
        assert!(
            !s.contains("ipplane_"),
            "{} references another ipplane crate",
            p.display()
        );
    }
}

fn collect(dir: &Path, depth: usize, base: &Path, out: &mut Vec<String>) {
    if depth > 4 {
        return;
    }
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.file_name().is_some_and(|n| n == "target") {
            continue;
        }
        if p.is_dir() {
            collect(&p, depth + 1, base, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            let rel = p
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push(format!("crates/{rel}"));
        }
    }
}

#[test]
fn rs_tree_matches_f1() {
    let base = root().join("crates");
    let mut got = Vec::new();
    collect(&base, 1, &base, &mut got);
    got.sort();
    let mut want: Vec<String> = [
        "control-plane/src/lib.rs",
        "control-plane/src/intent.rs",
        "control-plane/src/reconciler.rs",
        "control-plane/src/policy.rs",
        "control-plane/src/capability.rs",
        "control-plane/src/coalesce.rs",
        // Wave 2 step 1 (approved by Shin): policy loader.
        "control-plane/src/policy_loader.rs",
        // Wave 1.1 (approved addition, Option B): diagnostic CLI.
        "control-plane/src/bin/ipplane-diag.rs",
        "control-plane/tests/capability_coalesce.rs",
        "domain/src/lib.rs",
        "domain/src/error.rs",
        "domain/src/clock.rs",
        "domain/src/journal.rs",
        "domain/src/sweep.rs",
        "domain/src/session_state.rs",
        "domain/src/accounts_loader.rs",
        "domain/src/challenge.rs",
        "domain/src/snapshot.rs",
        "domain/src/canary.rs",
        "domain/src/queue.rs",
        "domain/src/asn_cache.rs",
        "domain/src/blast.rs",
        "domain/src/quarantine.rs",
        "domain/src/lease.rs",
        "domain/tests/f1_import_dag.rs",
        "domain/tests/f2_429_no_failover.rs",
        "domain/tests/f3_quorum_vote.rs",
        "domain/tests/f4_uk_immutable.rs",
        "domain/tests/canary_brake.rs",
        "domain/tests/snapshot_zombie.rs",
        "platform/src/lib.rs",
        "platform/src/win/mod.rs",
        "platform/src/win/filters.rs",
        "proxy-adapters/src/lib.rs",
        "proxy-adapters/src/webhook.rs",
        "ui/src/lib.rs",
        "ui/src/ipc.rs",
        "ui/src/state.rs",
    ]
    .iter()
    .map(|s| format!("crates/{s}"))
    .collect();
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn workspace_has_no_unused_runtime_deps() {
    let text = std::fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let v: toml::Table = toml::from_str(&text).unwrap();
    let deps = v["workspace"]["dependencies"].as_table().unwrap();
    for gone in ["tokio", "bytes", "tracing-subscriber"] {
        assert!(
            !deps.contains_key(gone),
            "workspace still declares unused `{gone}`"
        );
    }
}
