//! `ipplane-diag` (Wave 1.1): read-only diagnostic. Loads `policy.toml` and `docs/accounts.yaml`,
//! runs the tag sweep against the backend, and prints the guards in force.
//!
//! Usage:
//! * `ipplane-diag [REPO_ROOT]` (default `.`): the report; on Windows it ends with the WFP check.
//! * `ipplane-diag --wfp-check [REPO_ROOT]` (Windows, elevated, read-only): only the WFP conflict
//!   check. Exit code 0 = PASS, 2 = WARN, 3 = FAIL, 1 = could not check.
//! * `ipplane-diag --wfp-cleanup --force` (Windows, elevated) deletes any IppLane WFP filters
//!   left behind; `ipplane-diag --pf-cleanup --force` does the same on macOS. `--force` is
//!   required because cleanup also removes filters of a running IppLane instance.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use ipplane_control_plane::policy::Policy;
use ipplane_control_plane::policy_loader::load_policy;
use ipplane_domain::accounts_loader::{load_accounts, Account};
use ipplane_domain::lease::ensure_flippable;
use ipplane_domain::quarantine::BypassSet;
use ipplane_domain::sweep::{sweep_by_tag, TAG_PREFIX};
use ipplane_platform::win::conflict::Report;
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
    /// `None` = look for the policy the installed or portable app uses.
    WfpCheck {
        root: Option<String>,
    },
    WfpCleanup {
        force: bool,
    },
    PfCleanup {
        force: bool,
    },
}

fn parse_args(args: &[String]) -> Mode {
    match args.first().map(String::as_str) {
        Some("--wfp-check") => Mode::WfpCheck {
            root: args.get(1).cloned(),
        },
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

/// First folder of `candidates` that holds a `policy.toml`.
fn find_root(candidates: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    candidates
        .into_iter()
        .find(|d| d.join("policy.toml").is_file())
}

/// Same order as the desktop app: `IPPLANE_ROOT`, the current folder, next to the executable,
/// the data folder of an installed app, then the shipped defaults.
fn default_roots() -> Vec<PathBuf> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_owned));
    [
        std::env::var_os("IPPLANE_ROOT").map(PathBuf::from),
        Some(PathBuf::from(".")),
        exe_dir.clone(),
        std::env::var_os("ProgramData").map(|p| PathBuf::from(p).join("IppLane")),
        exe_dir.map(|d| d.join("defaults")),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// WFP conflict check against the bypass PERMITs of the policy under `root`: text and exit code.
fn wfp_check(root: Option<&str>) -> Result<(String, i32), String> {
    let root = match root {
        Some(r) => PathBuf::from(r),
        None => find_root(default_roots())
            .ok_or("không tìm thấy policy.toml; chạy `ipplane-diag --wfp-check <thư mục>`")?,
    };
    let file = root.join("policy.toml");
    let policy = load_policy(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let bypass = policy.bypass_set().map_err(|e| e.to_string())?;
    let report = wfp_report(&bypass)?;
    Ok((
        format!(
            "=== Kiểm tra xung đột WFP ({}) ===\n{}",
            file.display(),
            report.render()
        ),
        report.verdict.exit_code(),
    ))
}

#[cfg(windows)]
fn wfp_report(bypass: &BypassSet) -> Result<Report, String> {
    use ipplane_platform::win::wfp::{filter_specs, WfpEngine};
    let state = WfpEngine::open_static()
        .and_then(|e| e.read_state())
        .map_err(|e| format!("không đọc được WFP ({e}); mở terminal bằng Run as administrator"))?;
    Ok(ipplane_platform::win::conflict::analyze(
        &state,
        &filter_specs(bypass),
    ))
}

#[cfg(not(windows))]
fn wfp_report(_: &BypassSet) -> Result<Report, String> {
    Err("--wfp-check is only available on Windows".into())
}

/// The plain report; on Windows followed by the WFP check. Not being elevated is stated, never
/// shown as a PASS, and does not fail the report itself.
fn report(root: &str) -> Result<String, String> {
    let mut out = run(Path::new(root))?;
    if cfg!(windows) {
        match wfp_check(Some(root)) {
            Ok((text, _)) => out.push_str(&text),
            Err(e) => {
                let _ = writeln!(out, "KẾT QUẢ WFP: CHƯA KIỂM TRA ({e})");
            }
        }
    }
    Ok(out)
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
        Mode::Report(root) => report(&root).map(|t| (t, 0)),
        Mode::WfpCheck { root } => wfp_check(root.as_deref()),
        Mode::WfpCleanup { force } => wfp_cleanup(force).map(|t| (t, 0)),
        Mode::PfCleanup { force } => pf_cleanup(force).map(|t| (t, 0)),
    };
    match result {
        Ok((text, code)) => {
            print!("{text}");
            std::process::exit(code);
        }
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
    fn args_wfp_check_with_and_without_root() {
        assert_eq!(
            parse_args(&["--wfp-check".into()]),
            Mode::WfpCheck { root: None }
        );
        assert_eq!(
            parse_args(&["--wfp-check".into(), "D:/repo".into()]),
            Mode::WfpCheck {
                root: Some("D:/repo".into())
            }
        );
    }

    #[test]
    fn policy_is_searched_in_order() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert_eq!(
            find_root([PathBuf::from("no/such/dir"), repo.clone()]),
            Some(repo)
        );
        assert_eq!(find_root([PathBuf::from("no/such/dir")]), None);
    }

    #[test]
    fn wfp_check_never_passes_without_a_policy() {
        let e = wfp_check(Some("no/such/dir")).unwrap_err();
        assert!(e.contains("policy.toml"), "{e}");
    }

    #[cfg(not(windows))]
    #[test]
    fn wfp_check_is_an_error_off_windows() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let e = wfp_check(repo.to_str()).unwrap_err();
        assert!(e.contains("only available on Windows"), "{e}");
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
