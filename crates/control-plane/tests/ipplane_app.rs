//! End-to-end tests of the `ipplane` binary: exit codes, messages, and (Windows, elevated,
//! `IPPLANE_WFP_SMOKE=1`) a real run that blocks and releases a loopback lane.

#[cfg(windows)]
use std::io::Write;
use std::path::Path;
#[cfg(windows)]
use std::process::Stdio;
use std::process::{Command, Output};

fn ipplane() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ipplane"))
}

fn write_config(dir: &Path, proxy_a: &str, proxy_b: &str) {
    std::fs::create_dir_all(dir.join("docs")).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        include_str!("../../../policy.toml"),
    )
    .unwrap();
    std::fs::write(
        dir.join("presets.toml"),
        include_str!("../../../presets.toml"),
    )
    .unwrap();
    std::fs::write(
        dir.join("docs/accounts.yaml"),
        format!(
            "accounts:\n  - {{id: acc_a, region: Us, locked_region: false, asn: 100, proxy_url: \"{proxy_a}\"}}\n  - {{id: acc_b, region: Ca, locked_region: false, asn: 200, proxy_url: \"{proxy_b}\"}}\n"
        ),
    )
    .unwrap();
}

fn run(args: &[&str], root: &Path) -> Output {
    ipplane()
        .args(args)
        .arg("--root")
        .arg(root)
        .output()
        .unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn validate_passes_on_a_clean_config() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        "socks5://203.0.113.1:1080",
        "socks5://203.0.113.2:1080",
    );
    let o = run(&["validate"], dir.path());
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(
        text(&o.stdout).contains("2 account(s), 0 issue(s)"),
        "{}",
        text(&o.stdout)
    );
}

#[test]
fn plan_is_a_dry_run_that_lists_every_account() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        "socks5://203.0.113.1:1080",
        "socks5://203.0.113.2:1080",
    );
    let o = run(&["plan"], dir.path());
    let out = text(&o.stdout);
    assert_eq!(o.status.code(), Some(0));
    assert!(
        out.contains("dry-run") && out.contains("acc_a") && out.contains("acc_b"),
        "{out}"
    );
}

#[test]
fn validate_flags_unprotected_accounts_with_exit_code_2() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        "socks5://203.0.113.1:1080",
        "socks5://no-such-host.invalid:1080",
    );
    let o = run(&["validate"], dir.path());
    assert_eq!(o.status.code(), Some(2));
    let out = text(&o.stdout);
    assert!(
        out.contains("UNPROTECTED") && out.contains("acc_b"),
        "{out}"
    );
}

#[test]
fn broken_or_missing_config_exits_1_naming_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let o = run(&["validate"], dir.path());
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o.stderr).contains("policy.toml"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn usage_on_bad_arguments() {
    let o = ipplane().output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stderr).contains("usage"), "{}", text(&o.stderr));
    let o = ipplane().arg("frobnicate").output().unwrap();
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn partial_runs_only_the_safe_accounts_and_lists_the_excluded_ones() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        "socks5://203.0.113.1:1080",
        "socks5://no-such-host.invalid:1080",
    );
    let o = run(&["plan", "--partial"], dir.path());
    let out = text(&o.stdout);
    assert!(out.contains("EXCLUDED"), "{out}");
    assert!(out.contains("PARTIAL: 1 tài khoản bị loại"), "{out}");
    assert_eq!(o.status.code(), Some(0), "{}{}", out, text(&o.stderr));
}

#[test]
fn run_refuses_to_start_with_issues_unless_allowed() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        "socks5://203.0.113.1:1080",
        "socks5://no-such-host.invalid:1080",
    );
    let o = run(&["run"], dir.path());
    assert_eq!(o.status.code(), Some(2));
    assert!(
        text(&o.stderr).contains("--allow-issues"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn cleanup_needs_force() {
    let o = ipplane().arg("cleanup").output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stderr).contains("--force"), "{}", text(&o.stderr));
}

/// Real run on loopback (Windows, elevated): a netfail blocks only that account's lane, clean
/// checks release it, and `quit` leaves nothing behind.
#[cfg(windows)]
#[test]
fn run_blocks_and_releases_a_real_lane() {
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::Duration;

    if std::env::var("IPPLANE_WFP_SMOKE").as_deref() != Ok("1") {
        eprintln!("ipplane_app run: skipped (set IPPLANE_WFP_SMOKE=1 as Administrator)");
        return;
    }
    let la = TcpListener::bind("127.0.0.1:0").unwrap();
    let lb = TcpListener::bind("127.0.0.1:0").unwrap();
    let (pa, pb) = (
        la.local_addr().unwrap().port(),
        lb.local_addr().unwrap().port(),
    );
    let can = |p: u16| {
        TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], p)),
            Duration::from_secs(2),
        )
        .is_ok()
    };
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        &format!("socks5://127.0.0.1:{pa}"),
        &format!("socks5://127.0.0.1:{pb}"),
    );

    let mut child = ipplane()
        .args(["run", "--ttl-ms", "6000", "--root"])
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::thread::sleep(Duration::from_secs(3)); // engine open + bypass installed
    assert!(can(pa) && can(pb));
    writeln!(stdin, "signal acc_a netfail").unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert!(!can(pa), "acc_a's lane must be blocked");
    assert!(can(pb), "acc_b's lane must stay open");
    writeln!(stdin, "quit").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("bye"), "{}", text(&out.stdout));
    assert!(can(pa) && can(pb), "quit must roll everything back");
}
