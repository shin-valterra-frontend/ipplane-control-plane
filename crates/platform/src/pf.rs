//! macOS packet-filter (`pf`) enforcement. The rule model is the same [`WfpFilterSpec`] list the
//! Windows backend installs (same safety rails), rendered as `pf` rules in one anchor.
//!
//! Everything here is portable and tested on every OS: rendering is pure and `pfctl` is reached
//! through the [`Runner`] trait, so only [`SysRunner`] ever touches the machine. No `unsafe`.
//!
//! Semantics mirrored from WFP: every PERMIT (control/media bypass) is emitted with `quick`
//! before any BLOCK, so a block can never override the bypass; lane BLOCKs match one remote
//! address and port over TCP and UDP.

use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

use parking_lot::Mutex;

use crate::win::wfp::{
    validate_rails, PortSide, RailError, WfpAction, WfpFilterSpec, WfpLayer, WfpMatch,
};

/// Anchor IppLane owns. Names under `com.apple/` are evaluated by the stock macOS `pf.conf`
/// (`anchor "com.apple/*"`), so no edit of the system ruleset is needed.
pub const ANCHOR: &str = "com.apple/ipplane";

/// Why a pf operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PfError {
    /// The rule list violates a kill-switch rail (same rails as WFP).
    Rail(RailError),
    /// A spec cannot be expressed as a pf rule.
    Render(String),
    /// `pfctl` failed.
    Pfctl(String),
}

impl std::fmt::Display for PfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rail(r) => write!(f, "safety rail violated: {r:?}"),
            Self::Render(m) => write!(f, "cannot render pf rule: {m}"),
            Self::Pfctl(m) => write!(f, "pfctl: {m}"),
        }
    }
}

impl std::error::Error for PfError {}

fn proto_name(p: u8) -> Result<&'static str, PfError> {
    match p {
        6 => Ok("tcp"),
        17 => Ok("udp"),
        other => Err(PfError::Render(format!("unsupported IP protocol {other}"))),
    }
}

fn v4(addr: u32, mask: u32) -> String {
    let ip = Ipv4Addr::from(addr);
    let prefix = mask.count_ones();
    if prefix == 32 {
        ip.to_string()
    } else {
        format!("{ip}/{prefix}")
    }
}

fn v6(addr: [u8; 16], prefix: u8) -> String {
    let ip = Ipv6Addr::from(addr);
    if prefix == 128 {
        ip.to_string()
    } else {
        format!("{ip}/{prefix}")
    }
}

/// Render one spec as a pf rule line.
fn render_one(s: &WfpFilterSpec) -> Result<String, PfError> {
    let (dir, family) = match s.layer {
        WfpLayer::AuthConnectV4 => ("out", "inet"),
        WfpLayer::AuthRecvAcceptV4 => ("in", "inet"),
        WfpLayer::AuthConnectV6 => ("out", "inet6"),
        WfpLayer::AuthRecvAcceptV6 => ("in", "inet6"),
    };
    if !s.apps.is_empty() {
        return Err(PfError::Render(
            "pf cannot limit a rule to one program".into(),
        ));
    }
    let mut proto: Option<String> = None;
    let mut remote_addr: Option<String> = None;
    let mut remote_port: Option<u16> = None;
    let mut local_port: Option<u16> = None;
    match s.matcher {
        WfpMatch::RemoteV4 { addr, mask } => remote_addr = Some(v4(addr, mask)),
        WfpMatch::RemoteV6 { addr, prefix } => remote_addr = Some(v6(addr, prefix)),
        WfpMatch::ProtoPort {
            proto: p,
            port,
            side,
        } => {
            proto = Some(proto_name(p)?.to_owned());
            match side {
                PortSide::Remote => remote_port = Some(port),
                PortSide::Local => local_port = Some(port),
            }
        }
        WfpMatch::LaneV4 { addr, port } => {
            proto = Some("{ tcp udp }".to_owned());
            remote_addr = Some(v4(addr, u32::MAX));
            remote_port = Some(port);
        }
        WfpMatch::LaneV6 { addr, port } => {
            proto = Some("{ tcp udp }".to_owned());
            remote_addr = Some(v6(addr, 128));
            remote_port = Some(port);
        }
        WfpMatch::Lan | WfpMatch::OffLoopback { .. } => {
            return Err(PfError::Render("only used in per-program rules".into()));
        }
    }
    let endpoint = |addr: Option<&String>, port: Option<u16>| {
        let mut t = addr.map_or_else(|| "any".to_owned(), Clone::clone);
        if let Some(p) = port {
            t.push_str(&format!(" port {p}"));
        }
        t
    };
    // out: the peer is the destination; in: the peer is the source.
    let (src, dst) = if dir == "out" {
        (
            endpoint(None, local_port),
            endpoint(remote_addr.as_ref(), remote_port),
        )
    } else {
        (
            endpoint(remote_addr.as_ref(), remote_port),
            endpoint(None, local_port),
        )
    };
    let action = match s.action {
        WfpAction::Permit => "pass",
        WfpAction::Block => "block drop",
    };
    let proto = proto.map_or_else(String::new, |p| format!(" proto {p}"));
    Ok(format!(
        "{action} {dir} quick {family}{proto} from {src} to {dst}"
    ))
}

/// Render a validated spec list as the full anchor ruleset: PERMITs first (heaviest first), then
/// BLOCKs, one `quick` rule each, so evaluation order equals WFP weight order.
///
/// # Errors
/// [`PfError::Rail`] for a rail violation, [`PfError::Render`] for an inexpressible spec.
pub fn render_rules(specs: &[WfpFilterSpec]) -> Result<String, PfError> {
    validate_rails(specs).map_err(PfError::Rail)?;
    let mut ordered: Vec<&WfpFilterSpec> = specs.iter().collect();
    ordered.sort_by_key(|s| (s.action == WfpAction::Block, std::cmp::Reverse(s.weight)));
    let mut out = String::new();
    for s in ordered {
        out.push_str(&render_one(s)?);
        out.push('\n');
    }
    Ok(out)
}

/// Runs `pfctl`. Real runs need root.
pub trait Runner: Send + Sync {
    /// Run `pfctl` with `args` (and `stdin`), returning combined stdout/stderr.
    ///
    /// # Errors
    /// A message when `pfctl` cannot start or exits non-zero.
    fn pfctl(&self, args: &[&str], stdin: Option<&str>) -> Result<String, String>;
}

/// The real `pfctl`.
pub struct SysRunner;

impl Runner for SysRunner {
    fn pfctl(&self, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
        let mut child = Command::new("pfctl")
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start pfctl: {e}"))?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        if out.status.success() {
            Ok(text)
        } else {
            Err(text.trim().to_owned())
        }
    }
}

/// A line of `pfctl -s rules` that is a rule, not a notice such as "No ALTQ support in kernel".
fn is_rule(line: &str) -> bool {
    const KEYWORDS: [&str; 9] = [
        "pass",
        "block",
        "match",
        "anchor",
        "scrub",
        "antispoof",
        "nat",
        "rdr",
        "no ",
    ];
    KEYWORDS.iter().any(|k| line.starts_with(k))
}

/// `Token : 123` line printed by `pfctl -E`.
fn parse_token(out: &str) -> Option<String> {
    out.lines()
        .find(|l| l.trim_start().starts_with("Token"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, t)| t.trim().to_owned())
        .filter(|t| !t.is_empty())
}

/// Installs, swaps and removes IppLane's pf anchor.
pub struct PfEngine<R: Runner> {
    runner: R,
    anchor: String,
    token: Mutex<Option<String>>,
}

impl<R: Runner> PfEngine<R> {
    /// Engine over `runner` using `anchor`.
    #[must_use]
    pub fn new(runner: R, anchor: &str) -> Self {
        Self {
            runner,
            anchor: anchor.to_owned(),
            token: Mutex::new(None),
        }
    }

    /// Install `specs` (rails enforced), enabling pf if needed. Loading an anchor replaces its
    /// previous ruleset in one step, so this is also the atomic swap.
    ///
    /// # Errors
    /// [`PfError`] for a rail violation, an inexpressible rule, or a `pfctl` failure.
    pub fn install(&self, specs: &[WfpFilterSpec]) -> Result<usize, PfError> {
        let text = render_rules(specs)?;
        let mut token = self.token.lock();
        if token.is_none() {
            let out = self.runner.pfctl(&["-E"], None).map_err(PfError::Pfctl)?;
            *token = parse_token(&out);
        }
        self.runner
            .pfctl(&["-a", &self.anchor, "-f", "-"], Some(&text))
            .map_err(PfError::Pfctl)?;
        Ok(text.lines().count())
    }

    /// Alias of [`install`](Self::install): pf swaps the whole anchor atomically.
    ///
    /// # Errors
    /// As [`install`](Self::install).
    pub fn replace(&self, specs: &[WfpFilterSpec]) -> Result<usize, PfError> {
        self.install(specs)
    }

    /// Rules currently loaded in the anchor.
    ///
    /// # Errors
    /// [`PfError::Pfctl`] if `pfctl` fails.
    pub fn list(&self) -> Result<Vec<String>, PfError> {
        let out = self
            .runner
            .pfctl(&["-a", &self.anchor, "-s", "rules"], None)
            .map_err(PfError::Pfctl)?;
        Ok(out
            .lines()
            .map(str::trim)
            .filter(|l| is_rule(l))
            .map(str::to_owned)
            .collect())
    }

    /// Remove every IppLane rule and release this engine's pf enable reference. Returns how many
    /// rules were loaded before.
    ///
    /// # Errors
    /// [`PfError::Pfctl`] if the flush fails (the rules stay; retry or run `cleanup --force`).
    pub fn remove_all(&self) -> Result<usize, PfError> {
        let n = self.list().map(|l| l.len()).unwrap_or(0);
        self.runner
            .pfctl(&["-a", &self.anchor, "-F", "all"], None)
            .map_err(PfError::Pfctl)?;
        if let Some(t) = self.token.lock().take() {
            // Restores pf to its previous enabled/disabled state; failure here is harmless.
            let _ = self.runner.pfctl(&["-X", &t], None);
        }
        Ok(n)
    }
}

/// Why [`watch`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEnd {
    /// No heartbeat within the TTL.
    Expired,
    /// The parent closed the channel (exited or crashed).
    ParentGone,
}

/// Dead-man loop for the separate watchdog process: every message is a heartbeat; on silence or
/// on the parent disappearing, call `flush` once and return. pf rules outlive a crashed process,
/// so unlike WFP's dynamic session this is what keeps a crash from stranding a BLOCK.
pub fn watch(rx: &Receiver<()>, ttl: Duration, mut flush: impl FnMut()) -> WatchEnd {
    loop {
        match rx.recv_timeout(ttl) {
            Ok(()) => {}
            Err(RecvTimeoutError::Timeout) => {
                flush();
                return WatchEnd::Expired;
            }
            Err(RecvTimeoutError::Disconnected) => {
                flush();
                return WatchEnd::ParentGone;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win::wfp::{filter_specs, kill_specs};
    use ipplane_domain::accounts_loader::AccountId;
    use ipplane_domain::killswitch::{KillPlan, LaneBlock};
    use ipplane_domain::quarantine::BypassSet;
    use std::sync::mpsc;
    use std::sync::Arc;

    fn bypass() -> BypassSet {
        BypassSet::from_policy(
            &[
                "100.64.0.0/10".into(),
                "fd7a:115c:a1e0::/48".into(),
                "192.168.0.0/16".into(),
            ],
            &[9000],
            &[1935],
        )
        .unwrap()
    }

    fn lane(ip: &str, port: u16) -> LaneBlock {
        LaneBlock {
            account: AccountId("a".into()),
            ip: ip.parse().unwrap(),
            port,
            weight: 4,
            locked: false,
        }
    }

    fn kill(blocks: Vec<LaneBlock>) -> Vec<WfpFilterSpec> {
        kill_specs(
            &bypass(),
            &KillPlan {
                blocks,
                ttl_ms: 30_000,
            },
        )
    }

    #[test]
    fn permit_only_ruleset_has_the_bypass_and_no_block() {
        let r = render_rules(&filter_specs(&bypass())).unwrap();
        assert!(
            r.contains("pass out quick inet from any to 100.64.0.0/10"),
            "{r}"
        );
        assert!(
            r.contains("pass out quick inet6 from any to fd7a:115c:a1e0::/48"),
            "{r}"
        );
        assert!(
            r.contains("pass out quick inet proto udp from any to any port 9000"),
            "{r}"
        );
        assert!(
            r.contains("pass out quick inet proto tcp from any to any port 1935"),
            "{r}"
        );
        assert!(
            r.contains("pass in quick inet from 100.64.0.0/10 to any"),
            "{r}"
        );
        assert!(!r.contains("block"), "{r}");
    }

    #[test]
    fn lane_block_is_exact_endpoint_over_tcp_and_udp_and_comes_after_every_pass() {
        let r = render_rules(&kill(vec![lane("203.0.113.12", 1080)])).unwrap();
        let block = r
            .lines()
            .position(|l| l == "block drop out quick inet proto { tcp udp } from any to 203.0.113.12 port 1080")
            .unwrap_or_else(|| panic!("lane rule missing: {r}"));
        let last_pass = r
            .lines()
            .enumerate()
            .filter(|(_, l)| l.starts_with("pass"))
            .map(|(i, _)| i)
            .max()
            .unwrap();
        assert!(last_pass < block, "every PERMIT precedes every BLOCK: {r}");
    }

    #[test]
    fn ipv6_lane_uses_inet6() {
        let r = render_rules(&kill(vec![lane("2001:db8::7", 443)])).unwrap();
        assert!(
            r.contains(
                "block drop out quick inet6 proto { tcp udp } from any to 2001:db8::7 port 443"
            ),
            "{r}"
        );
    }

    #[test]
    fn rails_are_enforced_before_anything_is_rendered() {
        let mut specs = kill(vec![lane("203.0.113.12", 1080)]);
        specs.retain(|s| s.action == WfpAction::Block); // a bare BLOCK, no bypass
        assert!(matches!(render_rules(&specs), Err(PfError::Rail(_))));
    }

    #[test]
    fn unsupported_protocol_is_refused() {
        let mut specs = filter_specs(&bypass());
        specs.push(WfpFilterSpec {
            name: "x".into(),
            layer: WfpLayer::AuthConnectV4,
            matcher: WfpMatch::ProtoPort {
                proto: 1,
                port: 1,
                side: PortSide::Remote,
            },
            weight: 14,
            action: WfpAction::Permit,
            apps: Vec::new(),
        });
        assert!(matches!(render_rules(&specs), Err(PfError::Render(_))));
    }

    type Call = (Vec<String>, Option<String>);

    #[derive(Clone, Default)]
    struct Fake {
        calls: Arc<Mutex<Vec<Call>>>,
        list_out: Arc<Mutex<String>>,
        fail_flush: Arc<Mutex<bool>>,
    }

    impl Runner for Fake {
        fn pfctl(&self, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
            self.calls.lock().push((
                args.iter().map(|s| (*s).to_owned()).collect(),
                stdin.map(str::to_owned),
            ));
            match args {
                ["-E"] => Ok("pf enabled\nToken : 424242\n".into()),
                ["-a", _, "-s", "rules"] => Ok(self.list_out.lock().clone()),
                ["-a", _, "-F", "all"] if *self.fail_flush.lock() => Err("denied".into()),
                _ => Ok(String::new()),
            }
        }
    }

    fn calls(f: &Fake) -> Vec<Vec<String>> {
        f.calls.lock().iter().map(|c| c.0.clone()).collect()
    }

    #[test]
    fn install_enables_pf_once_then_loads_the_anchor_from_stdin() {
        let f = Fake::default();
        let e = PfEngine::new(f.clone(), ANCHOR);
        let n = e.install(&filter_specs(&bypass())).unwrap();
        assert!(n > 0);
        e.replace(&kill(vec![lane("203.0.113.12", 1080)])).unwrap();
        let c = calls(&f);
        assert_eq!(
            c.iter().filter(|a| a[0] == "-E").count(),
            1,
            "enable once: {c:?}"
        );
        let loads: Vec<_> = f
            .calls
            .lock()
            .iter()
            .filter(|(a, _)| a.contains(&"-f".to_owned()))
            .cloned()
            .collect();
        assert_eq!(loads.len(), 2);
        assert_eq!(loads[0].0, ["-a", ANCHOR, "-f", "-"]);
        assert!(loads[1]
            .1
            .as_ref()
            .unwrap()
            .contains("block drop out quick"));
    }

    #[test]
    fn a_rail_violation_never_reaches_pfctl() {
        let f = Fake::default();
        let e = PfEngine::new(f.clone(), ANCHOR);
        let mut specs = kill(vec![lane("203.0.113.12", 1080)]);
        specs.retain(|s| s.action == WfpAction::Block);
        assert!(e.install(&specs).is_err());
        assert!(calls(&f).is_empty());
    }

    #[test]
    fn remove_all_flushes_the_anchor_and_releases_the_enable_token() {
        let f = Fake::default();
        *f.list_out.lock() = "pass out quick all\nblock drop out quick all\n".into();
        let e = PfEngine::new(f.clone(), ANCHOR);
        e.install(&filter_specs(&bypass())).unwrap();
        assert_eq!(e.remove_all().unwrap(), 2);
        let c = calls(&f);
        assert!(c.contains(&vec!["-a".into(), ANCHOR.into(), "-F".into(), "all".into()]));
        assert!(c.contains(&vec!["-X".into(), "424242".into()]), "{c:?}");
    }

    #[test]
    fn a_failed_flush_is_reported_and_keeps_the_token() {
        let f = Fake::default();
        let e = PfEngine::new(f.clone(), ANCHOR);
        e.install(&filter_specs(&bypass())).unwrap();
        *f.fail_flush.lock() = true;
        assert!(matches!(e.remove_all(), Err(PfError::Pfctl(_))));
        assert!(!calls(&f).iter().any(|a| a[0] == "-X"));
    }

    #[test]
    fn list_ignores_pfctl_notices_that_are_not_rules() {
        let f = Fake::default();
        *f.list_out.lock() =
            "No ALTQ support in kernel\nALTQ related functions disabled\npass out quick inet from any to 100.64.0.0/10 flags S/SA keep state\nblock drop out quick inet proto tcp from any to 203.0.113.9 port = 1080\n".into();
        let e = PfEngine::new(f, ANCHOR);
        let rules = e.list().unwrap();
        assert_eq!(rules.len(), 2, "{rules:?}");
        assert!(rules
            .iter()
            .all(|r| r.starts_with("pass") || r.starts_with("block")));
        *e.runner.list_out.lock() = "No ALTQ support in kernel\n".into();
        assert!(
            e.list().unwrap().is_empty(),
            "only a notice means an empty anchor"
        );
    }

    #[test]
    fn token_parsing() {
        assert_eq!(parse_token("x\nToken : 99\n").as_deref(), Some("99"));
        assert_eq!(parse_token("no token here"), None);
    }

    #[test]
    fn watchdog_flushes_on_silence_and_on_parent_exit_but_not_while_beating() {
        let (tx, rx) = mpsc::channel();
        let mut flushed = 0;
        tx.send(()).unwrap();
        tx.send(()).unwrap();
        drop(tx); // parent gone after two beats
        assert_eq!(
            watch(&rx, Duration::from_millis(500), || flushed += 1),
            WatchEnd::ParentGone
        );
        assert_eq!(flushed, 1);

        let (tx, rx) = mpsc::channel::<()>();
        let mut flushed = 0;
        assert_eq!(
            watch(&rx, Duration::from_millis(30), || flushed += 1),
            WatchEnd::Expired
        );
        assert_eq!(flushed, 1);
        drop(tx);
    }
}
