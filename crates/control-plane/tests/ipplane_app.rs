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
fn e2e_import_match_validate_partial_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // two US accounts that only have host names (no IP): fail-closed, and a sample entry
    write_config(root, "socks5://a.example:1080", "socks5://b.example:1080");
    let original = std::fs::read_to_string(root.join("docs/accounts.yaml")).unwrap();
    assert_eq!(run(&["validate"], root).status.code(), Some(2));
    let pre = run(&["preflight", "--json"], root);
    assert_eq!(pre.status.code(), Some(2));
    let v: serde_json::Value =
        serde_json::from_str(text(&pre.stdout).lines().last().unwrap()).unwrap();
    assert_eq!(v["canRun"], false);
    assert_eq!(v["geoip"]["status"], "missing");

    // one live "proxy" (a listening loopback port) for the US account
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let list = root.join("us.txt");
    std::fs::write(
        &list,
        format!("127.0.0.1:{port}:user:secret\n10.0.0.9:80\n"),
    )
    .unwrap();
    let imp = run(
        &[
            "pool",
            "import",
            "--file",
            list.to_str().unwrap(),
            "--region",
            "US",
            "--allow-private",
            "--check",
        ],
        root,
    );
    let out = text(&imp.stdout);
    assert!(out.contains("thêm 2") || out.contains("thêm 1"), "{out}");
    assert!(out.contains("proxy còn sống"), "{out}");
    assert!(!out.contains("secret"), "credentials never printed");

    // preview changes nothing; apply gives the first US account the live proxy only
    let dry = run(&["pool", "match", "--dry-run"], root);
    assert_eq!(
        std::fs::read_to_string(root.join("docs/accounts.yaml")).unwrap(),
        original
    );
    assert!(text(&dry.stdout).contains("GÁN"), "{}", text(&dry.stdout));
    assert!(!text(&dry.stdout).contains("secret"));
    let ap = run(&["pool", "match", "--apply"], root);
    assert_eq!(
        ap.status.code(),
        Some(0),
        "{}{}",
        text(&ap.stdout),
        text(&ap.stderr)
    );
    assert!(root.join("docs/accounts.yaml.bak").exists());
    assert!(root.join("state/matches.json").exists());
    assert!(root.join("logs/match-audit.jsonl").exists());

    // acc_b (Ca) still has no IP: whole-fleet ON stays fail-closed, partial excludes it
    assert_eq!(run(&["validate"], root).status.code(), Some(2));
    let part = run(&["plan", "--partial"], root);
    let p = text(&part.stdout);
    assert!(p.contains("EXCLUDED") && p.contains("acc_b"), "{p}");
    let pre = run(&["preflight", "--json", "--partial"], root);
    let v: serde_json::Value =
        serde_json::from_str(text(&pre.stdout).lines().last().unwrap()).unwrap();
    assert_eq!(
        (
            v["canRun"].clone(),
            v["accounts"]["active"].clone(),
            v["accounts"]["excluded"].clone()
        ),
        (true.into(), 1.into(), 1.into())
    );

    // rollback: the exact original file is back and validate behaves as before
    let rb = run(&["pool", "match", "--rollback"], root);
    assert_eq!(rb.status.code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(root.join("docs/accounts.yaml")).unwrap(),
        original
    );
    assert_eq!(run(&["validate"], root).status.code(), Some(2));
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
