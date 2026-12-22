//! `ipplane-diag` (Wave 1.1): read-only diagnostic. Loads `policy.toml` and `docs/accounts.yaml`,
//! runs the tag sweep against the backend, and prints the guards in force.
//!
//! Usage: `ipplane-diag [REPO_ROOT]` (default `.`), `ipplane-diag --pf-cleanup --force` (macOS),
//! or `ipplane-diag --wfp-cleanup --force`
//! (Windows, elevated) to delete any IppLane WFP filters left behind. `--force` is required
//! because cleanup also removes filters of a running IppLane instance.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::Path;

use ipplane_control_plane::policy::Policy;
use ipplane_control_plane::policy_loader::load_policy;
use ipplane_domain::accounts_loader::{load_accounts, Account};
use ipplane_domain::lease::ensure_flippable;
use ipplane_domain::sweep::{sweep_by_tag, TAG_PREFIX};
use ipplane_platform::{InMemoryBackend, PlatformBackend};

/// Human-readable status report.
fn render(policy: &Policy, accounts: &[Account], swept: &[String]) -> String {
    let mut out = String::new();
    let c = &policy.capability;
    let _ = writeln!(
        out,
        "policy: lease_ttl={}s coalesce={}ms nonce_ring={} blast_threshold={}% canary_brakes={}/{}/{}",
        c.lease_ttl_secs,
        c.coalesce_window_ms,
        c.nonce_ring_size,
        policy.blast.threshold_pct,
        policy.canary.hits_1_brake,
        policy.canary.hits_2_brake,
        policy.canary.hits_3_brake,
    );
    let _ = writeln!(out, "bypass: {}", policy.bypass.cidrs.join(", "));
    let _ = writeln!(out, "accounts: {}", accounts.len());
    for a in accounts {
        let guard = if ensure_flippable(a).is_err() {
            "IMMUTABLE_ISLAND"
        } else {
            "flippable (same region, other ASN)"
        };
        let _ = writeln!(
            out,
            "  {:<12} {:?} asn={:<6} {}",
            a.id.0, a.region, a.asn.0, guard
        );
    }
    if swept.is_empty() {
        let _ = writeln!(out, "zombies swept: 0");
    } else {
        let _ = writeln!(out, "zombies swept: {} [{}]", swept.len(), swept.join(", "));
    }
    out
}

/// Load configuration under `root` and produce the report.
fn run(root: &Path) -> Result<String, String> {
    let policy = load_policy(&root.join("policy.toml")).map_err(|e| format!("policy.toml: {e}"))?;
    let accounts = load_accounts(&root.join("docs/accounts.yaml"))
        .map_err(|e| format!("accounts.yaml: {e}"))?;
    // Wave 1: no WFP backend yet; an empty in-memory backend stands in (real sweep in Wave 2).
    let backend = InMemoryBackend::new(Vec::new());
    let mut live = backend.enumerate_tagged(TAG_PREFIX)?;
    let swept = sweep_by_tag(&mut live, &[]);
    Ok(render(&policy, &accounts, &swept))
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Report(String),
    WfpCleanup { force: bool },
    PfCleanup { force: bool },
}

fn parse_args(args: &[String]) -> Mode {
    match args.first().map(String::as_str) {
        Some("--wfp-cleanup") => Mode::WfpCleanup {
            force: args.iter().any(|a| a == "--force"),
        },
        Some("--pf-cleanup") => Mode::PfCleanup {
            force: args.iter().any(|a| a == "--force"),
        },
        Some(root) => Mode::Report(root.to_owned()),
        None => Mode::Report(".".into()),
    }
}

const CLEANUP_NEEDS_FORCE: &str = "--wfp-cleanup also removes the filters of a running IppLane \
     instance; stop IppLane first, then re-run with --wfp-cleanup --force";

#[cfg(windows)]
fn wfp_cleanup(force: bool) -> Result<String, String> {
    if !force {
        return Err(CLEANUP_NEEDS_FORCE.into());
    }
    let engine = ipplane_platform::win::wfp::WfpEngine::open_static().map_err(|e| e.to_string())?;
    let n = engine.remove_all_ipplane().map_err(|e| e.to_string())?;
    Ok(format!(
        "wfp cleanup: removed {n} IppLane filter(s) and the IppLane sublayer\n"
    ))
}

#[cfg(not(windows))]
fn wfp_cleanup(force: bool) -> Result<String, String> {
    if !force {
        return Err(CLEANUP_NEEDS_FORCE.into());
    }
    Err("--wfp-cleanup is only available on Windows".into())
}

/// macOS: flush IppLane's pf anchor (needs root; also stops a running ipplane's rules).
fn pf_cleanup(force: bool) -> Result<String, String> {
    use ipplane_platform::pf::{PfEngine, SysRunner, ANCHOR};
    if !force {
        return Err(CLEANUP_NEEDS_FORCE.replace("--wfp-cleanup", "--pf-cleanup"));
    }
    let n = PfEngine::new(SysRunner, ANCHOR)
        .remove_all()
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "pf cleanup: removed {n} IppLane rule(s) from the {ANCHOR} anchor\n"
    ))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match parse_args(&args) {
        Mode::Report(root) => run(Path::new(&root)),
        Mode::WfpCleanup { force } => wfp_cleanup(force),
        Mode::PfCleanup { force } => pf_cleanup(force),
    };
    match result {
        Ok(report) => print!("{report}"),
        Err(e) => {
            eprintln!("ipplane-diag: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipplane_domain::accounts_loader::parse_accounts;

    fn accounts() -> Vec<Account> {
        parse_accounts(include_str!("../../../../docs/accounts.yaml")).unwrap()
    }

    #[test]
    fn pf_cleanup_flag_is_parsed_and_needs_force() {
        assert_eq!(
            parse_args(&["--pf-cleanup".into(), "--force".into()]),
            Mode::PfCleanup { force: true }
        );
        assert_eq!(
            parse_args(&["--pf-cleanup".into()]),
            Mode::PfCleanup { force: false }
        );
        assert!(pf_cleanup(false).unwrap_err().contains("--pf-cleanup"));
    }

    #[test]
    fn report_marks_uk_island() {
        let out = render(&Policy::default(), &accounts(), &[]);
        let uk = out.lines().find(|l| l.contains("acc_uk_01")).unwrap();
        assert!(uk.contains("IMMUTABLE_ISLAND"), "{uk}");
        let us = out.lines().find(|l| l.contains("acc_us_01")).unwrap();
        assert!(us.contains("flippable"), "{us}");
    }

    #[test]
    fn report_shows_policy_guards() {
        let out = render(&Policy::default(), &[], &[]);
        assert!(out.contains("lease_ttl=3s"));
        assert!(out.contains("coalesce=200ms"));
        assert!(out.contains("blast_threshold=10%"));
        assert!(out.contains("zombies swept: 0"));
    }

    #[test]
    fn report_lists_swept_zombies() {
        let out = render(&Policy::default(), &[], &["z1".to_string()]);
        assert!(out.contains("zombies swept: 1 [z1]"));
    }

    #[test]
    fn run_on_repo_root_succeeds() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let out = run(&root).unwrap();
        assert!(out.contains("accounts: 5"));
    }

    #[test]
    fn run_on_missing_root_is_err() {
        assert!(run(std::path::Path::new("no/such/dir")).is_err());
    }

    #[test]
    fn run_rejects_invalid_policy() {
        let dir = std::env::temp_dir().join(format!("ipplane-diag-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        let policy = include_str!("../../../../policy.toml")
            .replace("threshold_pct = 10", "threshold_pct = 0");
        std::fs::write(dir.join("policy.toml"), policy).unwrap();
        std::fs::write(
            dir.join("docs/accounts.yaml"),
            include_str!("../../../../docs/accounts.yaml"),
        )
        .unwrap();
        let err = run(&dir).unwrap_err();
        std::fs::remove_dir_all(&dir).ok();
        assert!(err.contains("threshold_pct"), "{err}");
    }

    #[test]
    fn args_default_to_report_on_cwd() {
        assert_eq!(parse_args(&[]), Mode::Report(".".into()));
        assert_eq!(
            parse_args(&["D:/repo".into()]),
            Mode::Report("D:/repo".into())
        );
    }

    #[test]
    fn args_wfp_cleanup_flag() {
        assert_eq!(
            parse_args(&["--wfp-cleanup".into()]),
            Mode::WfpCleanup { force: false }
        );
        assert_eq!(
            parse_args(&["--wfp-cleanup".into(), "--force".into()]),
            Mode::WfpCleanup { force: true }
        );
    }

    #[test]
    fn wfp_cleanup_without_force_refuses() {
        let e = wfp_cleanup(false).unwrap_err();
        assert!(e.contains("--force"), "{e}");
    }
}
