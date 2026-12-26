//! Command layer of the `ipplane` app: configuration loading, the operator command language and its
//! execution against a [`Fleet`]. Kept free of I/O loops so it is fully testable.
//!
//! Operator commands (one per line, as typed into `ipplane run`):
//! `status`, `log`, `signal <account> <throttle|netfail|hard|soft|healthy>`,
//! `check <account> <clean|throttled|dirty>`, `probe <account> <ok|fail|throttle>`, `quit`.

use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;

use ipplane_domain::accounts_loader::{load_accounts, AccountId};
use ipplane_domain::error::{NetFailKind, Quorum, Signal, SoftReason};
use ipplane_domain::killswitch::{lane_of, KillError};
use ipplane_domain::probation::CheckResult;

use crate::fleet::{Fleet, FleetBackend, FleetConfig, LeakGuard};
use crate::policy_loader::{load_policy, load_presets};

const USAGE: &str = "usage: status | log | quit | signal <account> <throttle|netfail|hard|soft|healthy> | check <account> <clean|throttled|dirty> | probe <account> <ok|fail|throttle>";

/// Kind of health signal an operator (or a probe script) can inject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalKind {
    Throttle,
    NetFail,
    Hard,
    Soft,
    Healthy,
}

/// Result of one probation check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckKind {
    Clean,
    Throttled,
    Dirty,
}

/// Result of one proxy check through an account's local port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    Ok,
    Fail,
    Throttle,
}

/// One operator command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Status,
    /// One line of JSON for GUIs and scripts.
    Snapshot,
    /// Re-read the config files and apply one account's change to the running fleet.
    ReloadAccount {
        account: String,
    },
    Log,
    Quit,
    Signal {
        account: String,
        kind: SignalKind,
    },
    Check {
        account: String,
        result: CheckKind,
    },
    /// Result of a proxy check made outside (the GUI), weighed like real traffic.
    Probe {
        account: String,
        result: ProbeKind,
    },
}

/// Parse one command line.
///
/// # Errors
/// A usage message when the line is empty, unknown or malformed.
pub fn parse_command(line: &str) -> Result<Command, String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        ["status"] => Ok(Command::Status),
        ["snapshot"] => Ok(Command::Snapshot),
        ["reload-account", account] => Ok(Command::ReloadAccount {
            account: (*account).to_owned(),
        }),
        ["log"] => Ok(Command::Log),
        ["quit" | "exit"] => Ok(Command::Quit),
        ["signal", account, kind] => {
            let kind = match *kind {
                "throttle" => SignalKind::Throttle,
                "netfail" => SignalKind::NetFail,
                "hard" => SignalKind::Hard,
                "soft" => SignalKind::Soft,
                "healthy" => SignalKind::Healthy,
                other => return Err(format!("unknown signal `{other}`; {USAGE}")),
            };
            Ok(Command::Signal {
                account: (*account).to_owned(),
                kind,
            })
        }
        ["check", account, result] => {
            let result = match *result {
                "clean" => CheckKind::Clean,
                "throttled" => CheckKind::Throttled,
                "dirty" => CheckKind::Dirty,
                other => return Err(format!("unknown check result `{other}`; {USAGE}")),
            };
            Ok(Command::Check {
                account: (*account).to_owned(),
                result,
            })
        }
        ["probe", account, result] => {
            let result = match *result {
                "ok" => ProbeKind::Ok,
                "fail" => ProbeKind::Fail,
                "throttle" => ProbeKind::Throttle,
                other => return Err(format!("unknown probe result `{other}`; {USAGE}")),
            };
            Ok(Command::Probe {
                account: (*account).to_owned(),
                result,
            })
        }
        _ => Err(USAGE.to_owned()),
    }
}

fn state_line<B: FleetBackend>(fleet: &Fleet<B>, who: &AccountId) -> String {
    let row = fleet.status().into_iter().find(|r| &r.account == who);
    row.map_or_else(String::new, |r| {
        format!(
            "{}: {:?}, lane {}",
            who.0,
            r.state,
            if r.lane_blocked { "BLOCKED" } else { "open" }
        )
    })
}

/// Run a command against the fleet and return what to print.
///
/// # Errors
/// A message for an unknown account or a journal failure; the fleet stays consistent.
pub fn execute<B: FleetBackend>(fleet: &mut Fleet<B>, cmd: &Command) -> Result<String, String> {
    match cmd {
        Command::Quit => Ok("bye".to_owned()),
        Command::Log => Ok(fleet.log().join("\n")),
        Command::ReloadAccount { account } => fleet
            .reload_account(&AccountId(account.clone()))
            .map_err(|e| e.to_string()),
        Command::Snapshot => {
            let rows = fleet.status();
            let groups: Vec<serde_json::Value> = fleet
                .group_status()
                .into_iter()
                .map(|g| {
                    serde_json::json!({
                        "group": g.group, "accounts": g.accounts,
                        "active": g.active, "dead": g.dead,
                    })
                })
                .collect();
            let details = fleet.account_details();
            let samples = details.iter().filter(|a| a.plan_state == "sample").count();
            let excluded = details
                .iter()
                .filter(|a| a.plan_state == "excluded")
                .count();
            let active = rows
                .iter()
                .filter(|r| r.state == ipplane_domain::session_state::SessionState::Active)
                .filter(|r| {
                    details
                        .iter()
                        .any(|a| a.id == r.account && a.plan_state == "active")
                })
                .count();
            Ok(serde_json::json!({
                "total": rows.len() - samples,
                "samples": samples,
                "excluded": excluded,
                "active": active,
                "blocked": rows.iter().filter(|r| r.lane_blocked).count(),
                "paused": fleet.is_paused(),
                "armed": fleet.armed(),
                "leakGuard": match fleet.leak_guard() {
                    LeakGuard::On(n) => serde_json::json!({ "programs": n }),
                    LeakGuard::Off(why) => serde_json::json!({ "programs": 0, "reason": why }),
                },
                "groups": groups,
                "accounts": fleet
                    .account_details()
                    .into_iter()
                    .map(|a| {
                        serde_json::json!({
                            "id": a.id.0, "group": a.group, "region": a.region_code,
                            "endpoint": a.endpoint, "ip": a.ip.map(|i| i.to_string()),
                            "state": format!("{:?}", a.state), "blocked": a.lane_blocked,
                            "locked": a.locked,
                            "planState": a.plan_state, "excludeReason": a.exclude_reason,
                            "localPort": a.local_port,
                        })
                    })
                    .collect::<Vec<_>>(),
                "dead": fleet
                    .dead_accounts()
                    .into_iter()
                    .map(|(id, group)| serde_json::json!({ "id": id.0, "group": group }))
                    .collect::<Vec<_>>(),
            })
            .to_string())
        }
        Command::Status => {
            let mut out = format!(
                "pool: {}\n",
                if fleet.is_paused() {
                    "PAUSED (blast cap)"
                } else {
                    "running"
                }
            );
            for r in fleet.status() {
                let probation = r
                    .probation_pct
                    .map_or_else(String::new, |p| format!(" probation {p}%"));
                out.push_str(&format!(
                    "{:<14} {:<12} lane {}{probation}\n",
                    r.account.0,
                    format!("{:?}", r.state),
                    if r.lane_blocked { "BLOCKED" } else { "open" },
                ));
            }
            Ok(out)
        }
        Command::Signal { account, kind } => {
            let who = AccountId(account.clone());
            let signal = match kind {
                SignalKind::Throttle => Signal::Throttle {
                    retry_after: None,
                    hit_count: 1,
                },
                SignalKind::NetFail => Signal::NetFail {
                    kind: NetFailKind::Timeout,
                },
                SignalKind::Hard => Signal::HardChallenge {
                    tier_hits: 2,
                    quorum: Quorum::TwoOfThree,
                },
                SignalKind::Soft => Signal::SoftChallenge {
                    reason: SoftReason::SingleSource,
                },
                SignalKind::Healthy => Signal::Healthy,
            };
            fleet.on_signal(&who, &signal).map_err(|e| e.to_string())?;
            Ok(state_line(fleet, &who))
        }
        Command::Probe { account, result } => {
            let who = AccountId(account.clone());
            let signal = match result {
                ProbeKind::Ok => Signal::Healthy,
                ProbeKind::Fail => Signal::NetFail {
                    kind: NetFailKind::Timeout,
                },
                ProbeKind::Throttle => Signal::Throttle {
                    retry_after: None,
                    hit_count: 1,
                },
            };
            fleet.on_probe(&who, &signal).map_err(|e| e.to_string())?;
            Ok(state_line(fleet, &who))
        }
        Command::Check { account, result } => {
            let who = AccountId(account.clone());
            let result = match result {
                CheckKind::Clean => CheckResult::Clean,
                CheckKind::Throttled => CheckResult::Throttled,
                CheckKind::Dirty => CheckResult::Dirty,
            };
            let event = fleet.on_check(&who, result).map_err(|e| e.to_string())?;
            let pct = fleet
                .status()
                .into_iter()
                .find(|r| r.account == who)
                .and_then(|r| r.probation_pct)
                .map_or_else(|| "none".to_owned(), |p| format!("{p}%"));
            Ok(format!("{account}: probation {event:?}, ramp {pct}"))
        }
    }
}

/// Resolve a proxy host name to an IP using the system resolver.
#[must_use]
///
/// A host that resolves to several distinct addresses (round-robin proxies, dual-stack) returns
/// `None`: blocking one arbitrary address would leave the lane leaking via the others, so the
/// account is reported UNPROTECTED instead.
pub fn system_resolver(host: &str, port: u16) -> Option<IpAddr> {
    let addrs: Vec<IpAddr> = (host, port)
        .to_socket_addrs()
        .ok()?
        .map(|a| a.ip())
        .collect();
    single_address(&addrs)
}

/// The one address all of `addrs` agree on (IPv4-mapped IPv6 counts as IPv4), if there is exactly one.
#[must_use]
pub fn single_address(addrs: &[IpAddr]) -> Option<IpAddr> {
    let mut it = addrs.iter().map(IpAddr::to_canonical);
    let first = it.next()?;
    it.all(|a| a == first).then_some(first)
}

fn host_port(url: &str) -> Option<(String, u16)> {
    let hostport = ipplane_domain::killswitch::proxy_authority(url)?;
    let (host, port) = hostport.rsplit_once(':')?;
    Some((host.to_owned(), port.parse().ok()?))
}

/// Load `policy.toml`, `presets.toml` and `docs/accounts.yaml` under `root`, resolving the proxy
/// host names that are not IP literals with `resolve`.
///
/// # Errors
/// A message naming the file that could not be loaded or validated.
pub fn load_fleet_config(
    root: &Path,
    resolve: &dyn Fn(&str, u16) -> Option<IpAddr>,
) -> Result<FleetConfig, String> {
    load_fleet_config_from(root, None, resolve)
}

/// Like [`load_fleet_config`] but reading the accounts from `accounts_file` when given (instead
/// of `docs/accounts.yaml` under `root`). The file actually loaded is logged at INFO.
///
/// # Errors
/// A message naming the file that could not be loaded or validated.
pub fn load_fleet_config_from(
    root: &Path,
    accounts_file: Option<&Path>,
    resolve: &dyn Fn(&str, u16) -> Option<IpAddr>,
) -> Result<FleetConfig, String> {
    // policy and presets first, so their errors are reported before the accounts file's
    let policy = load_policy(&root.join("policy.toml")).map_err(|e| format!("policy.toml: {e}"))?;
    let presets =
        load_presets(&root.join("presets.toml")).map_err(|e| format!("presets.toml: {e}"))?;
    let file = accounts_file.map_or_else(|| root.join("docs/accounts.yaml"), Path::to_path_buf);
    let accounts = load_accounts(&file).map_err(|e| format!("accounts.yaml: {e}"))?;
    eprintln!(
        "INFO accounts file: {} ({} account(s))",
        file.display(),
        accounts.len()
    );
    Ok(assemble(policy, presets, accounts, resolve))
}

/// Like [`load_fleet_config`] but with the accounts supplied by the caller (for previewing an
/// edit before it is written to disk). `policy.toml` and `presets.toml` are read from `root`.
///
/// # Errors
/// A message naming the file that could not be loaded or validated.
pub fn build_fleet_config(
    root: &Path,
    accounts: Vec<ipplane_domain::accounts_loader::Account>,
    resolve: &dyn Fn(&str, u16) -> Option<IpAddr>,
) -> Result<FleetConfig, String> {
    let policy = load_policy(&root.join("policy.toml")).map_err(|e| format!("policy.toml: {e}"))?;
    let presets =
        load_presets(&root.join("presets.toml")).map_err(|e| format!("presets.toml: {e}"))?;
    Ok(assemble(policy, presets, accounts, resolve))
}

fn assemble(
    policy: crate::policy::Policy,
    presets: ipplane_domain::profile::Presets,
    accounts: Vec<ipplane_domain::accounts_loader::Account>,
    resolve: &dyn Fn(&str, u16) -> Option<IpAddr>,
) -> FleetConfig {
    let mut resolved: HashMap<AccountId, IpAddr> = HashMap::new();
    let mut cache: HashMap<(String, u16), Option<IpAddr>> = HashMap::new();
    for acc in &accounts {
        if acc.sample {
            continue; // templates are never resolved: no DNS, no log noise
        }
        if let Err(KillError::Unresolved(_)) = lane_of(acc, None) {
            // an explicit `resolved_ip` from the operator wins and needs no DNS lookup
            if let Some(ip) = acc
                .resolved_ip
                .as_deref()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            {
                eprintln!(
                    "INFO resolve {}: dùng resolved_ip {} khai báo trong accounts.yaml",
                    acc.id.0, ip
                );
                resolved.insert(acc.id.clone(), ip.to_canonical());
                continue;
            }
            if let Some((host, port)) = host_port(&acc.proxy_url) {
                let ip = *cache
                    .entry((host.clone(), port))
                    .or_insert_with(|| resolve(&host, port));
                if let Some(ip) = ip {
                    resolved.insert(acc.id.clone(), ip);
                }
            }
        }
    }
    FleetConfig {
        accounts,
        presets,
        policy,
        resolved,
    }
}

/// Starts every output line of [`run_loop`] that is not the reply to a command.
pub const EVENT_PREFIX: &str = "event: ";

/// Drive the fleet from a stream of command lines until `quit` or the input closes, renewing the
/// dead-man lease after every line and every `tick` of silence, then roll everything back.
///
/// # Errors
/// A message if the final rollback fails or output cannot be written.
pub fn run_loop<B: FleetBackend, W: std::io::Write>(
    fleet: &mut Fleet<B>,
    rx: &std::sync::mpsc::Receiver<String>,
    tick: std::time::Duration,
    heartbeat: &mut dyn FnMut(&Fleet<B>),
    out: &mut W,
) -> Result<(), String> {
    let say = |out: &mut W, text: &str| writeln!(out, "{text}").map_err(|e| e.to_string());
    loop {
        match rx.recv_timeout(tick) {
            Ok(line) if line.trim().is_empty() => {}
            Ok(line) => match parse_command(&line) {
                Ok(Command::Quit) => {
                    say(out, "bye")?;
                    break;
                }
                Ok(cmd) => match execute(fleet, &cmd) {
                    Ok(text) => say(out, text.trim_end())?,
                    Err(e) => say(out, &format!("error: {e}"))?,
                },
                Err(e) => say(out, &format!("error: {e}"))?,
            },
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
        // Not replies to any command: tagged so a one-line-in/one-line-out client can skip them.
        match fleet.pump_health() {
            Ok(isolated) => {
                for (who, state) in isolated {
                    say(out, &format!("{EVENT_PREFIX}isolated {} {state:?}", who.0))?;
                }
            }
            Err(e) => say(out, &format!("{EVENT_PREFIX}error: {e}"))?,
        }
        if let Err(e) = fleet.reconcile() {
            say(out, &format!("{EVENT_PREFIX}error: {e}"))?;
        }
        heartbeat(fleet);
    }
    fleet.shutdown().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::{Fleet, FleetBackend, FleetPlan};
    use ipplane_domain::accounts_loader::AccountId;
    use ipplane_domain::clock::ManualClock;
    use ipplane_domain::killswitch::LaneBlock;
    use ipplane_domain::quarantine::BypassSet;
    use std::sync::Arc;

    struct Null;
    impl FleetBackend for Null {
        fn install_bypass(&mut self, _: &BypassSet) -> Result<(), String> {
            Ok(())
        }
        fn kill_lane(&mut self, _: &LaneBlock) -> Result<(), String> {
            Ok(())
        }
        fn release_lane(&mut self, _: &AccountId) -> Result<(), String> {
            Ok(())
        }
        fn remove_all(&mut self) -> Result<(), String> {
            Ok(())
        }
    }

    fn write_config(dir: &std::path::Path, proxy: &str) {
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
                "accounts:\n  - {{id: acc_a, region: Us, locked_region: false, asn: 1, proxy_url: \"{proxy}\"}}\n  - {{id: acc_uk_01, region: Uk, locked_region: true, asn: 5089, proxy_url: \"socks5://203.0.113.50:1080\"}}\n"
            ),
        )
        .unwrap();
    }

    fn fleet_from(dir: &std::path::Path) -> Fleet<Null> {
        let cfg = load_fleet_config(dir, &|_, _| None).unwrap();
        let plan = FleetPlan::build(&cfg).unwrap();
        Fleet::start(plan, Null, Arc::new(ManualClock::new(1_000_000)), None).unwrap()
    }

    #[test]
    fn reload_account_command_applies_the_file_change_to_one_account() {
        let dir = std::env::temp_dir().join(format!("ipplane-reload-{}", std::process::id()));
        write_config(&dir, "socks5://203.0.113.20:1080");
        let mut fleet = fleet_from(&dir);
        let root = dir.clone();
        fleet.set_reloader(Box::new(move || {
            let cfg = load_fleet_config(&root, &|_, _| None)?;
            FleetPlan::build(&cfg).map_err(|e| e.to_string())
        }));
        assert_eq!(
            parse_command("reload-account acc_a").unwrap(),
            Command::ReloadAccount {
                account: "acc_a".into()
            }
        );
        // the operator edits the file, then the GUI sends the command
        let f = dir.join("docs/accounts.yaml");
        let y = std::fs::read_to_string(&f)
            .unwrap()
            .replace("203.0.113.20", "203.0.113.77");
        std::fs::write(&f, y).unwrap();
        let out = execute(
            &mut fleet,
            &Command::ReloadAccount {
                account: "acc_a".into(),
            },
        )
        .unwrap();
        assert!(out.contains("203.0.113.77:1080"), "{out}");
        let snap: serde_json::Value =
            serde_json::from_str(&execute(&mut fleet, &Command::Snapshot).unwrap()).unwrap();
        let a = snap["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == "acc_a")
            .unwrap()
            .clone();
        assert_eq!(a["ip"], "203.0.113.77");
        assert!(execute(
            &mut fleet,
            &Command::ReloadAccount {
                account: "nope".into()
            }
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_port_ignores_credentials() {
        assert_eq!(
            host_port("socks5://user:s3cret@proxy.example:1080/x"),
            Some(("proxy.example".to_owned(), 1080))
        );
        assert_eq!(host_port("socks5://h:9"), Some(("h".to_owned(), 9)));
        assert_eq!(host_port("garbage"), None);
    }

    #[test]
    fn resolved_ip_unblocks_a_hostname_without_dns_and_is_validated() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(
            root.join("policy.toml"),
            include_str!("../../../policy.toml"),
        )
        .unwrap();
        std::fs::write(
            root.join("presets.toml"),
            include_str!("../../../presets.toml"),
        )
        .unwrap();
        let y = "accounts:\n  - {id: a, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h.example:1080\", resolved_ip: \"198.51.100.7\"}\n  - {id: b, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h2.example:1080\", resolved_ip: \"not-an-ip\"}\n  - {id: c, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h3.example:1080\"}\n";
        let f = root.join("custom.yaml");
        std::fs::write(&f, y).unwrap();
        let asked = std::cell::RefCell::new(Vec::new());
        let cfg = load_fleet_config_from(root, Some(&f), &|h, _| {
            asked.borrow_mut().push(h.to_owned());
            None
        })
        .unwrap();
        assert_eq!(
            *asked.borrow(),
            ["h2.example", "h3.example"],
            "a valid resolved_ip needs no DNS"
        );
        assert_eq!(cfg.accounts.len(), 3);
        assert_eq!(cfg.resolved.len(), 1);
        assert_eq!(
            cfg.resolved[&AccountId("a".into())],
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn only_a_single_distinct_address_counts_as_resolved() {
        let a: IpAddr = "203.0.113.5".parse().unwrap();
        let m: IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        let b: IpAddr = "203.0.113.6".parse().unwrap();
        assert_eq!(single_address(&[a]), Some(a));
        assert_eq!(
            single_address(&[a, m]),
            Some(a),
            "mapped form is the same host"
        );
        assert_eq!(
            single_address(&[a, b]),
            None,
            "round-robin host stays UNPROTECTED"
        );
        assert_eq!(single_address(&[]), None);
    }

    #[test]
    fn each_proxy_host_is_resolved_once() {
        let dir = std::env::temp_dir().join(format!("ipplane-dedup-{}", std::process::id()));
        write_config(&dir, "socks5://proxy.example:1080");
        let mut yaml = std::fs::read_to_string(dir.join("docs/accounts.yaml")).unwrap();
        yaml.push_str("  - {id: acc_b, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://proxy.example:1080\"}\n  - {id: acc_c, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://proxy.example:1080\"}\n");
        std::fs::write(dir.join("docs/accounts.yaml"), yaml).unwrap();
        let calls = std::cell::Cell::new(0);
        let cfg = load_fleet_config(&dir, &|_, _| {
            calls.set(calls.get() + 1);
            Some("203.0.113.9".parse().unwrap())
        })
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(cfg.resolved.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_is_one_line_of_json_with_groups_and_counts() {
        let dir = std::env::temp_dir().join(format!("ipplane-snap-{}", std::process::id()));
        write_config(&dir, "socks5://203.0.113.20:1080");
        let mut fleet = fleet_from(&dir);
        assert_eq!(parse_command("snapshot").unwrap(), Command::Snapshot);
        let text = execute(&mut fleet, &Command::Snapshot).unwrap();
        assert!(!text.contains('\n'), "single line so a reader can frame it");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["total"], 2);
        assert_eq!(v["active"], 2);
        assert_eq!(v["paused"], false);
        assert_eq!(v["armed"], true);
        assert_eq!(v["leakGuard"]["programs"], 0);
        assert!(v["leakGuard"]["reason"].is_string());
        assert_eq!(v["groups"][0]["group"], "ungrouped");
        assert_eq!(v["groups"][0]["accounts"], 2);
        assert_eq!(v["dead"].as_array().unwrap().len(), 0);
        execute(
            &mut fleet,
            &Command::Signal {
                account: "acc_a".into(),
                kind: SignalKind::NetFail,
            },
        )
        .unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&execute(&mut fleet, &Command::Snapshot).unwrap()).unwrap();
        assert_eq!(v["dead"][0]["id"], "acc_a");
        let a = v["accounts"].as_array().unwrap();
        assert_eq!(a.len(), 2);
        let a0 = a.iter().find(|x| x["id"] == "acc_a").unwrap();
        assert_eq!(a0["region"], "US");
        assert_eq!(a0["endpoint"], "203.0.113.20:1080");
        assert_eq!(a0["ip"], "203.0.113.20");
        assert_eq!(a0["state"], "Failover");
        assert_eq!(a0["blocked"], true);
        let uk = a.iter().find(|x| x["id"] == "acc_uk_01").unwrap();
        assert_eq!(uk["region"], "UK");
        assert_eq!(uk["locked"], true);
        assert_eq!(v["dead"][0]["group"], "ungrouped");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_every_command() {
        assert_eq!(parse_command("status").unwrap(), Command::Status);
        assert_eq!(parse_command("  log ").unwrap(), Command::Log);
        assert_eq!(parse_command("quit").unwrap(), Command::Quit);
        assert_eq!(
            parse_command("signal acc_a netfail").unwrap(),
            Command::Signal {
                account: "acc_a".into(),
                kind: SignalKind::NetFail
            }
        );
        for (word, kind) in [
            ("throttle", SignalKind::Throttle),
            ("hard", SignalKind::Hard),
            ("soft", SignalKind::Soft),
            ("healthy", SignalKind::Healthy),
        ] {
            assert_eq!(
                parse_command(&format!("signal x {word}")).unwrap(),
                Command::Signal {
                    account: "x".into(),
                    kind
                }
            );
        }
        assert_eq!(
            parse_command("check acc_a dirty").unwrap(),
            Command::Check {
                account: "acc_a".into(),
                result: CheckKind::Dirty
            }
        );
    }

    #[test]
    fn rejects_malformed_commands_with_a_hint() {
        for bad in [
            "",
            "signal",
            "signal acc_a",
            "signal acc_a explode",
            "check acc_a",
            "check acc_a maybe",
            "frobnicate",
            "status extra",
        ] {
            let e = parse_command(bad).unwrap_err();
            assert!(!e.is_empty(), "{bad:?}");
        }
        assert!(parse_command("signal acc_a explode")
            .unwrap_err()
            .contains("throttle"));
    }

    #[test]
    fn load_config_reads_all_three_files_and_resolves_hostnames() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "socks5://proxy.example:1080");
        let seen = std::cell::RefCell::new(Vec::new());
        let cfg = load_fleet_config(dir.path(), &|host, port| {
            seen.borrow_mut().push((host.to_owned(), port));
            Some("198.51.100.7".parse().unwrap())
        })
        .unwrap();
        assert_eq!(cfg.accounts.len(), 2);
        assert_eq!(seen.into_inner(), vec![("proxy.example".to_string(), 1080)]);
        assert_eq!(cfg.resolved.len(), 1, "only hostnames are resolved");
        assert!(FleetPlan::build(&cfg).unwrap().issues().is_empty());
    }

    #[test]
    fn load_config_reports_which_file_is_broken() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "socks5://203.0.113.9:1080");
        std::fs::write(
            dir.path().join("presets.toml"),
            "default = \"ghost\"\n[profiles]\n",
        )
        .unwrap();
        let e = load_fleet_config(dir.path(), &|_, _| None).unwrap_err();
        assert!(e.contains("presets.toml"), "{e}");
        let e = load_fleet_config(std::path::Path::new("no/such/dir"), &|_, _| None).unwrap_err();
        assert!(e.contains("policy.toml"), "{e}");
    }

    #[test]
    fn execute_signal_then_status_shows_the_isolated_account() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "socks5://203.0.113.9:1080");
        let mut fleet = fleet_from(dir.path());
        assert!(
            execute(&mut fleet, &parse_command("signal acc_a netfail").unwrap())
                .unwrap()
                .contains("acc_a")
        );
        let status = execute(&mut fleet, &Command::Status).unwrap();
        assert!(
            status.contains("acc_a") && status.contains("Failover") && status.contains("BLOCKED"),
            "{status}"
        );
        assert!(
            status.contains("acc_uk_01") && status.contains("Active"),
            "{status}"
        );
    }

    #[test]
    fn execute_check_reports_probation_progress() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "socks5://203.0.113.9:1080");
        let mut fleet = fleet_from(dir.path());
        execute(&mut fleet, &parse_command("signal acc_a hard").unwrap()).unwrap();
        let out = execute(&mut fleet, &parse_command("check acc_a clean").unwrap()).unwrap();
        assert!(out.contains("probation"), "{out}");
    }

    #[test]
    fn execute_unknown_account_is_an_error_message_not_a_crash() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "socks5://203.0.113.9:1080");
        let mut fleet = fleet_from(dir.path());
        let e = execute(&mut fleet, &parse_command("signal ghost netfail").unwrap()).unwrap_err();
        assert!(e.contains("ghost"), "{e}");
    }

    #[test]
    fn execute_log_and_quit() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "socks5://203.0.113.9:1080");
        let mut fleet = fleet_from(dir.path());
        execute(&mut fleet, &parse_command("signal acc_a netfail").unwrap()).unwrap();
        assert!(execute(&mut fleet, &Command::Log)
            .unwrap()
            .contains("acc_a"));
        assert_eq!(execute(&mut fleet, &Command::Quit).unwrap(), "bye");
    }

    #[derive(Clone, Default)]
    struct Rec(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
    impl FleetBackend for Rec {
        fn install_bypass(&mut self, _: &BypassSet) -> Result<(), String> {
            self.0.lock().unwrap().push("bypass".into());
            Ok(())
        }
        fn kill_lane(&mut self, b: &LaneBlock) -> Result<(), String> {
            self.0.lock().unwrap().push(format!("kill:{}", b.account.0));
            Ok(())
        }
        fn release_lane(&mut self, a: &AccountId) -> Result<(), String> {
            self.0.lock().unwrap().push(format!("release:{}", a.0));
            Ok(())
        }
        fn remove_all(&mut self) -> Result<(), String> {
            self.0.lock().unwrap().push("remove_all".into());
            Ok(())
        }
    }

    #[test]
    fn run_loop_executes_lines_beats_the_heart_and_rolls_back_on_quit() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "socks5://203.0.113.9:1080");
        let cfg = load_fleet_config(dir.path(), &|_, _| None).unwrap();
        let rec = Rec::default();
        let mut fleet = Fleet::start(
            FleetPlan::build(&cfg).unwrap(),
            rec.clone(),
            Arc::new(ManualClock::new(1)),
            None,
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        for l in [
            "signal acc_a netfail",
            "bogus command",
            "status",
            "",
            "quit",
            "status",
        ] {
            tx.send(l.to_owned()).unwrap();
        }
        let mut beats = 0;
        let mut out = Vec::new();
        run_loop(
            &mut fleet,
            &rx,
            std::time::Duration::from_millis(5),
            &mut |_| beats += 1,
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("acc_a: Failover"), "{text}");
        assert!(
            text.contains("error:"),
            "bad lines are reported, not fatal: {text}"
        );
        assert!(text.contains("bye"), "{text}");
        assert!(beats >= 4, "heartbeat after every line: {beats}");
        let ev = rec.0.lock().unwrap().clone();
        assert_eq!(
            ev,
            vec!["bypass", "kill:acc_a", "release:acc_a", "remove_all"],
            "quit rolls everything back"
        );
    }

    #[test]
    fn failed_proxy_checks_isolate_the_account_and_announce_it() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "socks5://203.0.113.9:1080");
        let cfg = load_fleet_config(dir.path(), &|_, _| None).unwrap();
        let clock = ManualClock::new(1);
        let mut fleet = Fleet::start(
            FleetPlan::build(&cfg).unwrap(),
            Rec::default(),
            Arc::new(clock.clone()),
            None,
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..3 {
            tx.send("probe acc_a fail".to_owned()).unwrap();
        }
        tx.send("quit".to_owned()).unwrap();
        let mut out = Vec::new();
        let mut beat = |_: &Fleet<Rec>| clock.advance(15_000);
        run_loop(
            &mut fleet,
            &rx,
            std::time::Duration::from_millis(5),
            &mut beat,
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "acc_a: Active, lane open\nacc_a: Active, lane open\n\
             acc_a: Failover, lane BLOCKED\nevent: isolated acc_a Failover\nbye\n",
            "one reply per command, then the event"
        );
    }

    #[test]
    fn probe_results_are_parsed() {
        for (w, k) in [
            ("ok", ProbeKind::Ok),
            ("fail", ProbeKind::Fail),
            ("throttle", ProbeKind::Throttle),
        ] {
            assert_eq!(
                parse_command(&format!("probe acc_a {w}")).unwrap(),
                Command::Probe {
                    account: "acc_a".into(),
                    result: k
                }
            );
        }
        assert!(parse_command("probe acc_a maybe").is_err());
    }

    #[test]
    fn run_loop_rolls_back_when_input_closes() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "socks5://203.0.113.9:1080");
        let cfg = load_fleet_config(dir.path(), &|_, _| None).unwrap();
        let rec = Rec::default();
        let mut fleet = Fleet::start(
            FleetPlan::build(&cfg).unwrap(),
            rec.clone(),
            Arc::new(ManualClock::new(1)),
            None,
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        drop(tx);
        run_loop(
            &mut fleet,
            &rx,
            std::time::Duration::from_millis(5),
            &mut |_| {},
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(rec.0.lock().unwrap().last().unwrap(), "remove_all");
    }
}
