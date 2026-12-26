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
        "control-plane/src/leak_guard.rs",
        "control-plane/src/reconciler.rs",
        "control-plane/src/policy.rs",
        "control-plane/src/capability.rs",
        "control-plane/src/coalesce.rs",
        // Step 3: fleet layer.
        "control-plane/src/fleet.rs",
        "control-plane/src/accounts_edit.rs",
        "control-plane/src/atomic_file.rs",
        "control-plane/src/autoon.rs",
        "control-plane/src/geo.rs",
        "control-plane/src/geo_probe.rs",
        "control-plane/src/harvest.rs",
        "control-plane/src/local_proxy.rs",
        "control-plane/src/pool_ops.rs",
        "control-plane/src/pools.rs",
        "control-plane/src/pools_edit.rs",
        // Step 3: the `ipplane` app (command layer + binary).
        "control-plane/src/cli.rs",
        "control-plane/src/bin/ipplane.rs",
        // Wave 2 step 1 (approved by Shin): policy loader.
        "control-plane/src/policy_loader.rs",
        // Wave 1.1 (approved addition, Option B): diagnostic CLI.
        "control-plane/src/bin/ipplane-diag.rs",
        "control-plane/tests/capability_coalesce.rs",
        "control-plane/tests/fleet_wfp_smoke.rs",
        "control-plane/tests/ipplane_app.rs",
        "domain/src/lib.rs",
        "domain/src/error.rs",
        "domain/src/geo_pools.rs",
        "domain/src/health.rs",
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
        // Step 3 (delegated by Shin, 2026-12-22): #8 kill switch planning.
        "domain/src/killswitch.rs",
        // Step 3: #9 profiles/presets.
        "domain/src/profile.rs",
        // Step 3: #12 pre-warm and #15 probation.
        "domain/src/prewarm.rs",
        "domain/src/probation.rs",
        "domain/src/proxy_pool.rs",
        "domain/tests/f1_import_dag.rs",
        "domain/tests/f2_429_no_failover.rs",
        "domain/tests/f3_quorum_vote.rs",
        "domain/tests/f4_uk_immutable.rs",
        "domain/tests/canary_brake.rs",
        "domain/tests/snapshot_zombie.rs",
        "platform/src/lib.rs",
        "platform/src/pf.rs",
        "platform/src/win/mod.rs",
        "platform/src/win/filters.rs",
        "platform/src/win/conflict.rs",
        // Wave 2 step 2 (approved by Shin): real WFP backend + guarded smoke test.
        "platform/src/win/wfp.rs",
        "platform/tests/pf_smoke.rs",
        "platform/tests/wfp_smoke.rs",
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

fn scan_unsafe(dir: &Path, hits: &mut Vec<String>) {
    let re = regex_lite_unsafe();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.file_name().is_some_and(|n| n == "target") {
            continue;
        }
        if p.is_dir() {
            scan_unsafe(&p, hits);
        } else if p.extension().is_some_and(|x| x == "rs") {
            let rel = p.to_string_lossy().replace('\\', "/");
            let text = std::fs::read_to_string(&p).unwrap();
            if re(&text) && !rel.contains("/platform/src/win/") {
                hits.push(rel);
            }
        }
    }
}

/// Needles built at runtime so this file does not match its own scan.
fn needles() -> [String; 3] {
    let kw = ["un", "safe"].concat();
    [format!("{kw} {{"), format!("{kw} impl"), format!("{kw} fn")]
}

/// True if the text contains an `unsafe` block, impl or fn (not the word in docs or lint names).
fn regex_lite_unsafe() -> impl Fn(&str) -> bool {
    let n = needles();
    move |t: &str| {
        t.lines()
            .map(str::trim_start)
            .filter(|l| !l.starts_with("//"))
            .any(|l| n.iter().any(|x| l.contains(x.as_str())))
    }
}

#[test]
fn unsafe_only_under_platform_win() {
    let mut hits = Vec::new();
    scan_unsafe(&root().join("crates"), &mut hits);
    assert!(hits.is_empty(), "unsafe outside platform/src/win: {hits:?}");
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn every_unsafe_block_has_safety_comment() {
    let mut files = Vec::new();
    rs_files(&root().join("crates/platform/src/win"), &mut files);
    let n = needles();
    for p in files {
        let text = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim_start();
            if !t.starts_with("//") && n.iter().any(|x| t.contains(x.as_str())) {
                let window = &lines[i.saturating_sub(3)..i];
                assert!(
                    window.iter().any(|w| w.contains("// SAFETY:")),
                    "{}:{} unsafe without a // SAFETY: comment in the 3 lines above",
                    p.display(),
                    i + 1
                );
            }
        }
    }
}

#[test]
fn platform_denies_unsafe_on_windows_except_ffi_module() {
    let lib = std::fs::read_to_string(root().join("crates/platform/src/lib.rs")).unwrap();
    assert!(lib.contains(&["#![cfg_attr(windows, deny(un", "safe_code))]"].concat()));
    assert!(lib.contains("#![cfg_attr(not(windows), forbid(unsafe_code))]"));
    let mut files = Vec::new();
    rs_files(&root().join("crates"), &mut files);
    let allowed: Vec<_> = files
        .iter()
        .filter(|p| {
            let needle = ["allow(un", "safe_code)"].concat();
            std::fs::read_to_string(p).unwrap().contains(&needle)
        })
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    assert!(
        allowed.len() == 1 && allowed[0].ends_with("platform/src/win/wfp.rs"),
        "the unsafe-code allow must appear only in win/wfp.rs: {allowed:?}"
    );
}
