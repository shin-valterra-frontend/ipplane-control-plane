//! Fleet layer: expands presets over every account, validates the whole setup before anything is
//! touched (dry-run), and runs per-account health handling with failure isolation.
//!
//! Safety properties (all tested): one account's failure never touches another; 429 never fails
//! over (F2); a locked account is never rerouted (F4); the blast cap pauses the pool; recovery goes
//! through probation; shutdown releases lanes in reverse order and removes the bypass last.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use ipplane_domain::accounts_loader::{Account, AccountId, Asn};
use ipplane_domain::asn_cache::AsnIsolator;
use ipplane_domain::blast::{BlastRadiusCap, BlastVerdict};
use ipplane_domain::canary::{CanaryGuard, ThrottleHit};
use ipplane_domain::clock::Clock;
use ipplane_domain::error::{DomainError, NetFailKind, Signal};
use ipplane_domain::health::{HealthGate, Verdict};
use ipplane_domain::journal::Journal;
use ipplane_domain::killswitch::{
    lane_of, plan_lane_kill, KillError, Lane, LaneBlock, LANE_BLOCK_WEIGHT,
};
use ipplane_domain::probation::{CheckResult, Probation, ProbationConfig, ProbationEvent};
use ipplane_domain::profile::{KillMode as ProfileKillMode, Presets, Profile, ProfileError};
use ipplane_domain::quarantine::BypassSet;
use ipplane_domain::queue::ConcurrencyController;
use ipplane_domain::session_state::{next_state_for, SessionState};
use ipplane_platform::win::filters::plan_bypass_filters;

use crate::local_proxy::{Gateway, Upstream};
use crate::policy::Policy;
use std::path::PathBuf;

/// Clean checks and minimum time per probation stage (see #15).
const PROBATION_CLEAN_CHECKS: u32 = 3;
const PROBATION_MIN_MS: u64 = 60_000;
/// ASN isolation: this many throttles inside the window isolate the ASN (see #14).
const ASN_THRESHOLD: u32 = 3;
const ASN_WINDOW_MS: u64 = 120_000;

/// The operational log keeps at least half of this many lines.
const LOG_MAX: usize = 2_000;

/// Everything needed to build a plan.
#[derive(Debug, Clone)]
pub struct FleetConfig {
    pub accounts: Vec<Account>,
    pub presets: Presets,
    pub policy: Policy,
    /// IPs for accounts whose `proxy_url` host is a name (resolved by the caller).
    pub resolved: HashMap<AccountId, IpAddr>,
}

/// Why a plan or a runtime operation failed (fatal for the whole fleet).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FleetError {
    #[error("presets: {0}")]
    Profile(#[from] ProfileError),
    #[error("policy: {0}")]
    Policy(String),
    #[error("bypass: {0}")]
    Bypass(String),
    #[error("backend: {0}")]
    Backend(String),
    #[error("journal: {0}")]
    Journal(String),
    #[error("unknown account `{}`", .0 .0)]
    UnknownAccount(AccountId),
    #[error("duplicate account id `{}`", .0 .0)]
    DuplicateAccount(AccountId),
}

/// The operating-system side of the fleet (WFP on Windows; a fake in tests).
pub trait FleetBackend {
    /// Install the bypass PERMITs. Called once, before any lane can be killed.
    ///
    /// # Errors
    /// A message describing why the bypass could not be installed.
    fn install_bypass(&mut self, bypass: &BypassSet) -> Result<(), String>;
    /// Keep the programs `apps` from sending UDP or IPv6 around their local proxy port.
    ///
    /// # Errors
    /// A message when the system cannot do it; the rules installed before stay in force.
    fn guard_apps(&mut self, _apps: &[String]) -> Result<(), String> {
        Err("hệ điều hành này không chặn được theo từng ứng dụng".into())
    }
    /// Whether the installed rules are still in force (false after a dead-man expiry).
    fn armed(&self) -> bool {
        true
    }
    /// Re-push the current rule set (re-arms the dead-man).
    ///
    /// # Errors
    /// A message describing why the rules could not be re-installed.
    fn resync(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// Block one account's lane, leaving the bypass and all other lanes intact.
    ///
    /// # Errors
    /// A message describing why the block could not be installed.
    fn kill_lane(&mut self, block: &LaneBlock) -> Result<(), String>;
    /// Remove the block of one account's lane.
    ///
    /// # Errors
    /// A message describing why the block could not be removed.
    fn release_lane(&mut self, account: &AccountId) -> Result<(), String>;
    /// Block the lanes `add` and release those of `remove` in one step. Backends with
    /// transactions do all of it or nothing; this default goes lane by lane.
    ///
    /// # Errors
    /// A message describing why the lanes could not be changed.
    fn update_lanes(&mut self, add: &[LaneBlock], remove: &[AccountId]) -> Result<(), String> {
        remove.iter().try_for_each(|a| self.release_lane(a))?;
        add.iter().try_for_each(|b| self.kill_lane(b))
    }
    /// Remove every IppLane rule, bypass included.
    ///
    /// # Errors
    /// A message describing why the rules could not be removed.
    fn remove_all(&mut self) -> Result<(), String>;
}

/// One account in the plan.
#[derive(Debug, Clone)]
pub struct AccountPlan {
    pub id: AccountId,
    pub account: Account,
    pub asn: Asn,
    pub locked: bool,
    pub profile_name: String,
    pub profile: Profile,
    /// `None` when no safe lane exists; the account then cannot be killed fail-closed.
    pub lane: Option<Lane>,
    pub issues: Vec<String>,
    /// ACTIVE (protected, runs), EXCLUDED (left out and hard-blocked when its lane is known) or
    /// SAMPLE (template entry, ignored).
    pub state: PlanState,
}

/// What a run does with one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanState {
    Active,
    /// Left out of the run; the text says why.
    Excluded(String),
    Sample,
}

/// A validated, dry-runnable fleet configuration.
#[derive(Debug, Clone)]
pub struct FleetPlan {
    pub entries: Vec<AccountPlan>,
    pub bypass: BypassSet,
    pub policy: Policy,
    /// Lab mode (sample accounts run, with public proxies).
    pub lab: bool,
}

impl FleetPlan {
    /// Validate the presets and policy, resolve every account's profile (F4 enforced) and lane.
    /// Per-account lane problems are recorded as issues; they never abort the plan.
    ///
    /// # Errors
    /// [`FleetError`] when the presets/policy are invalid or an account resolves to a forbidden profile.
    pub fn build(cfg: &FleetConfig) -> Result<Self, FleetError> {
        Self::build_mode(cfg, false)
    }

    /// Lab mode: `sample: true` accounts run like real ones (with free public proxies); they
    /// are marked `lab` in the details and never stop being clearly labelled.
    ///
    /// # Errors
    /// Same as [`FleetPlan::build`].
    pub fn build_lab(cfg: &FleetConfig) -> Result<Self, FleetError> {
        Self::build_mode(cfg, true)
    }

    fn build_mode(cfg: &FleetConfig, lab: bool) -> Result<Self, FleetError> {
        cfg.presets.validate()?;
        let mut seen = std::collections::HashSet::new();
        for a in &cfg.accounts {
            if !seen.insert(a.id.0.as_str()) {
                return Err(FleetError::DuplicateAccount(a.id.clone()));
            }
        }
        cfg.policy
            .validate()
            .map_err(|e| FleetError::Policy(e.to_string()))?;
        let bypass = cfg
            .policy
            .bypass_set()
            .map_err(|e: DomainError| FleetError::Bypass(e.to_string()))?;
        let resolved = cfg.presets.resolve_all(&cfg.accounts)?;
        let mut entries: Vec<AccountPlan> = Vec::with_capacity(cfg.accounts.len());
        for (acc, (_, name, profile)) in cfg.accounts.iter().zip(resolved) {
            let mut issues = Vec::new();
            let lane = match lane_of(acc, cfg.resolved.get(&acc.id).copied()) {
                Ok(l) => match plan_lane_kill(&bypass, std::slice::from_ref(&l), 1) {
                    Ok(_) => Some(l),
                    Err(e) => {
                        issues.push(e.to_string());
                        None
                    }
                },
                Err(e) => {
                    issues.push(e.to_string());
                    None
                }
            };
            entries.push(AccountPlan {
                id: acc.id.clone(),
                account: acc.clone(),
                asn: acc.asn,
                locked: acc.locked_region,
                profile_name: name.to_owned(),
                profile: profile.clone(),
                lane,
                issues,
                state: PlanState::Active,
            });
        }
        // Two accounts on one lane: killing either would kill both, so neither gets a lane.
        let mut by_lane: HashMap<(IpAddr, u16), Vec<usize>> = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            if let Some(l) = &e.lane {
                by_lane.entry((l.ip, l.port)).or_default().push(i);
            }
        }
        for group in by_lane.values().filter(|g| g.len() > 1) {
            let names: Vec<String> = group.iter().map(|&i| entries[i].id.0.clone()).collect();
            for &i in group {
                entries[i].issues.push(
                    KillError::SharedLane {
                        a: AccountId(names[0].clone()),
                        b: AccountId(names[names.len() - 1].clone()),
                    }
                    .to_string(),
                );
                entries[i].lane = None;
            }
        }
        for e in &mut entries {
            if e.account.sample && !lab {
                e.state = PlanState::Sample;
                e.issues.clear(); // templates are never an error
            } else if e.account.exclude {
                e.state = PlanState::Excluded("tạm loại theo cấu hình (exclude: true)".into());
            }
        }
        Ok(Self {
            entries,
            bypass,
            policy: cfg.policy.clone(),
            lab,
        })
    }

    /// Partial mode (operator opt-in): every account that still has a problem becomes EXCLUDED
    /// instead of blocking the whole run. Returns how many were excluded.
    pub fn exclude_unsafe(&mut self) -> usize {
        let mut n = 0;
        for e in &mut self.entries {
            if e.state == PlanState::Active && !e.issues.is_empty() {
                e.state = PlanState::Excluded(e.issues[0].clone());
                n += 1;
            }
        }
        n
    }

    /// Accounts that take part in a run (not samples, not excluded).
    #[must_use]
    pub fn active(&self) -> Vec<&AccountPlan> {
        self.entries
            .iter()
            .filter(|e| e.state == PlanState::Active)
            .collect()
    }

    /// Every per-account problem that blocks a run, in account order. Samples never count and
    /// excluded accounts are accepted.
    #[must_use]
    pub fn issues(&self) -> Vec<(AccountId, String)> {
        self.entries
            .iter()
            .filter(|e| e.state == PlanState::Active)
            .flat_map(|e| e.issues.iter().map(|m| (e.id.clone(), m.clone())))
            .collect()
    }

    /// Human-readable dry-run report; touches nothing.
    #[must_use]
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let counted: Vec<&AccountPlan> = self
            .entries
            .iter()
            .filter(|e| e.state != PlanState::Sample)
            .collect();
        let bad = counted.iter().filter(|e| e.lane.is_none()).count();
        let samples = self.entries.len() - counted.len();
        let mut out = String::new();
        let _ = writeln!(out, "IppLane fleet plan (dry-run, nothing applied)");
        let _ = writeln!(
            out,
            "accounts: {} (protected: {}, unprotected: {bad})",
            counted.len(),
            counted.len() - bad
        );
        if samples > 0 {
            let _ = writeln!(out, "samples (ignored, not counted): {samples}");
        }
        let _ = writeln!(out, "blast threshold: {}%", self.policy.blast.threshold_pct);
        let _ = writeln!(out, "bypass rules:");
        for r in plan_bypass_filters(&self.bypass) {
            let _ = writeln!(out, "  {}", r.tag);
        }
        let _ = writeln!(out, "accounts:");
        for e in &self.entries {
            let lane = e.lane.as_ref().map_or_else(
                || format!("UNPROTECTED ({})", e.issues.join("; ")),
                |l| format!("lane {}:{}", l.ip, l.port),
            );
            let island = if e.locked { " [IMMUTABLE_ISLAND]" } else { "" };
            let tag = match &e.state {
                PlanState::Active => String::new(),
                PlanState::Sample => " [SAMPLE]".to_owned(),
                PlanState::Excluded(_) => " [EXCLUDED]".to_owned(),
            };
            let _ = writeln!(
                out,
                "  {:<14} {:<10} {}{}{}",
                e.id.0, e.profile_name, lane, island, tag
            );
        }
        out
    }
}

/// One line of fleet status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusRow {
    pub account: AccountId,
    pub state: SessionState,
    /// The account's lane is currently BLOCKed.
    pub lane_blocked: bool,
    /// Current probation ramp, while recovering.
    pub probation_pct: Option<u8>,
}

/// One account as an operator sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDetail {
    pub id: AccountId,
    pub group: String,
    /// Two-letter region code (US, UK, CA, SG, JP, KR).
    pub region_code: &'static str,
    /// `host:port` of the proxy, credentials removed.
    pub endpoint: String,
    /// Resolved egress IP the lane kill would block, if known.
    pub ip: Option<IpAddr>,
    pub state: SessionState,
    pub lane_blocked: bool,
    pub locked: bool,
    /// `active`, `excluded` or `sample`.
    pub plan_state: &'static str,
    /// Why an excluded account was left out.
    pub exclude_reason: Option<String>,
    /// `127.0.0.1` port the account's browser/app should use, when the gateway is open.
    pub local_port: Option<u16>,
}

/// `host:port` of a proxy URL with any `user:pass@` removed (never show credentials).
#[must_use]
pub fn proxy_endpoint(url: &str) -> String {
    let Some(rest) = url.split_once("://").map(|x| x.1) else {
        return "?".to_owned();
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let hostport = authority.rsplit_once('@').map_or(authority, |x| x.1);
    if hostport.is_empty() {
        "?".to_owned()
    } else {
        hostport.to_owned()
    }
}

/// Per-group summary (operator groups from `accounts.yaml`; `ungrouped` otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    pub group: String,
    pub accounts: u32,
    /// Accounts in the Active state.
    pub active: u32,
    /// Accounts failed over or quarantined.
    pub dead: u32,
}

fn lane_block(who: &AccountId, lane: &Lane, locked: bool) -> LaneBlock {
    LaneBlock {
        account: who.clone(),
        ip: lane.ip,
        port: lane.port,
        weight: LANE_BLOCK_WEIGHT,
        locked,
    }
}

/// `push` all items at once; when that fails and there are several, one by one. One result each.
fn in_one_push<T>(
    items: &[T],
    mut push: impl FnMut(&[T]) -> Result<(), String>,
) -> Vec<Result<(), String>> {
    if items.is_empty() {
        return Vec::new();
    }
    match push(items) {
        Err(_) if items.len() > 1 => items
            .iter()
            .map(|i| push(std::slice::from_ref(i)))
            .collect(),
        r => vec![r; items.len()],
    }
}

/// Whether the browsers are kept from going around their local proxy port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeakGuard {
    /// Not in force; the text says why.
    Off(String),
    /// In force for this many programs.
    On(usize),
}

struct AccState {
    session: SessionState,
    blocked: bool,
    probation: Option<Probation>,
    /// Probation passed but the lane release failed: keep retrying, never go Active while blocked.
    release_pending: bool,
}

/// The running fleet: per-account isolation, blast pause, probation recovery, rollback.
/// Rebuilds the plan from the config files on disk (for `reload_account`).
pub type Reloader = Box<dyn Fn() -> Result<FleetPlan, String>>;

pub struct Fleet<B: FleetBackend> {
    reloader: Option<Reloader>,
    plan: FleetPlan,
    backend: B,
    clock: Arc<dyn Clock>,
    journal: Option<Journal>,
    state: HashMap<AccountId, AccState>,
    guard: CanaryGuard,
    isolator: AsnIsolator,
    kill_order: Vec<AccountId>,
    paused: bool,
    log: Vec<String>,
    /// Local `127.0.0.1:<port>` gateways of the ACTIVE accounts (with the data root for ports).
    gateway: Option<(Gateway, PathBuf)>,
    leak_guard: LeakGuard,
    health: HealthGate,
    /// ACTIVE accounts whose local port could not be opened: useless until fixed.
    portless: Vec<AccountId>,
    /// Isolated, lane not blocked yet; empty between calls.
    to_block: Vec<AccountId>,
    /// Isolated by [`Fleet::on_health`], not yet returned by [`Fleet::pump_health`].
    isolated: Vec<(AccountId, SessionState)>,
}

impl<B: FleetBackend> Fleet<B> {
    /// Install the bypass and mark every account Active.
    ///
    /// # Errors
    /// [`FleetError::Backend`] if the bypass cannot be installed, [`FleetError::Journal`] if the
    /// journal cannot be written.
    pub fn start(
        plan: FleetPlan,
        mut backend: B,
        clock: Arc<dyn Clock>,
        journal: Option<Journal>,
    ) -> Result<Self, FleetError> {
        backend
            .install_bypass(&plan.bypass)
            .map_err(FleetError::Backend)?;
        let state = plan
            .entries
            .iter()
            .map(|e| {
                (
                    e.id.clone(),
                    AccState {
                        session: SessionState::Active,
                        blocked: false,
                        probation: None,
                        release_pending: false,
                    },
                )
            })
            .collect();
        let mut fleet = Self {
            reloader: None,
            guard: CanaryGuard::new(ipplane_domain::canary::CanaryPolicy::default()),
            isolator: AsnIsolator::new(ASN_THRESHOLD, ASN_WINDOW_MS),
            plan,
            backend,
            clock,
            journal,
            state,
            kill_order: Vec::new(),
            paused: false,
            log: Vec::new(),
            gateway: None,
            leak_guard: LeakGuard::Off("chưa bật".into()),
            health: HealthGate::default(),
            portless: Vec::new(),
            to_block: Vec::new(),
            isolated: Vec::new(),
        };
        fleet.journal_append("fleet.start", serde_json_value(fleet.plan.entries.len()))?;
        fleet.block_excluded()?;
        Ok(fleet)
    }

    /// Guard the browsers `apps` (see `leak_guard`). A failure never stops the fleet, whose lanes
    /// are safe without it, but it is logged and shown.
    pub fn enable_leak_guard(&mut self, apps: &[String]) {
        self.leak_guard = if !self.plan.policy.leak_guard.enabled {
            LeakGuard::Off("tắt trong policy.toml".into())
        } else if apps.is_empty() {
            LeakGuard::Off("không thấy trình duyệt nào trong danh sách".into())
        } else {
            match self.backend.guard_apps(apps) {
                Ok(()) => LeakGuard::On(apps.len()),
                Err(e) => LeakGuard::Off(e),
            }
        };
        self.log.push(match &self.leak_guard {
            LeakGuard::On(_) => format!("leak guard: ON for {}", apps.join(", ")),
            LeakGuard::Off(why) => format!("leak guard: OFF ({why})"),
        });
    }

    /// The `[leak_guard]` section this fleet runs with.
    #[must_use]
    pub fn leak_policy(&self) -> &crate::policy::LeakGuardPolicy {
        &self.plan.policy.leak_guard
    }

    /// Whether the leak guard is in force.
    #[must_use]
    pub fn leak_guard(&self) -> &LeakGuard {
        &self.leak_guard
    }

    fn now(&self) -> u64 {
        self.clock.now_unix_ms()
    }

    fn journal_append(&mut self, kind: &str, payload: serde_json::Value) -> Result<(), FleetError> {
        if let Some(j) = &mut self.journal {
            j.append(kind, payload)
                .map_err(|e| FleetError::Journal(e.to_string()))?;
        }
        Ok(())
    }

    fn entry(&self, who: &AccountId) -> Result<&AccountPlan, FleetError> {
        self.plan
            .entries
            .iter()
            .find(|e| &e.id == who)
            .ok_or_else(|| FleetError::UnknownAccount(who.clone()))
    }

    /// Feed a health signal for one account. Only that account (and the fleet-wide throttle
    /// brake / blast pause) is affected.
    ///
    /// # Errors
    /// [`FleetError::UnknownAccount`], or [`FleetError::Journal`] if the journal cannot be written.
    pub fn on_signal(&mut self, who: &AccountId, signal: &Signal) -> Result<(), FleetError> {
        if self.apply_signal(who, signal)? {
            self.kill_lanes_if_configured(std::slice::from_ref(who))?;
        }
        Ok(())
    }

    /// The state change of [`on_signal`](Self::on_signal) without touching the lane. Returns
    /// whether the state changed, in which case the caller owes the lane a kill.
    fn apply_signal(&mut self, who: &AccountId, signal: &Signal) -> Result<bool, FleetError> {
        let now = self.now();
        self.guard.maybe_recover(now);
        let (account, asn) = {
            let e = self.entry(who)?;
            (e.account.clone(), e.asn)
        };
        if matches!(signal, Signal::Throttle { .. }) {
            // F2: a throttle brakes the fleet and may isolate the ASN; it never fails anything over.
            self.guard.record_hit(ThrottleHit::Http429, now);
            self.isolator.record_throttle(asn, now);
            self.log.push(format!(
                "{}: throttled, brake {:.1}",
                who.0,
                self.guard.current_brake()
            ));
            return Ok(false);
        }
        let old = self.state[who].session;
        let new = next_state_for(&account, old, signal);
        if new == old {
            return Ok(false);
        }
        self.log.push(format!("{}: {old:?} -> {new:?}", who.0));
        if let Some(st) = self.state.get_mut(who) {
            st.session = new;
            // New evidence: a ramp earned under the old state does not carry over.
            st.probation = None;
            st.release_pending = false;
        }
        self.update_pause();
        Ok(true)
    }

    /// Feed one result of real traffic or of a proxy check. Unlike [`on_signal`](Self::on_signal)
    /// it is weighed first (see `HealthGate`): only a lasting failure isolates the account.
    ///
    /// # Errors
    /// [`FleetError::UnknownAccount`], or [`FleetError::Journal`] if the journal cannot be written.
    pub fn on_health(&mut self, who: &AccountId, signal: &Signal) -> Result<(), FleetError> {
        let r = self.weigh(who, signal);
        self.block_isolated().and(r)
    }

    fn weigh(&mut self, who: &AccountId, signal: &Signal) -> Result<(), FleetError> {
        self.entry(who)?;
        if !self.in_service(who) {
            return Ok(()); // already isolated, or never started
        }
        let peers: Vec<AccountId> = self
            .plan
            .entries
            .iter()
            .filter(|e| &e.id != who && self.in_service(&e.id))
            .map(|e| e.id.clone())
            .collect();
        match self.health.observe(who, signal, self.now(), &peers) {
            Verdict::Wait => Ok(()),
            Verdict::UplinkSuspect => {
                self.log.push(format!(
                    "{}: lỗi kéo dài nhưng tài khoản khác cũng lỗi, nghi mạng của máy; chưa cách ly",
                    who.0
                ));
                Ok(())
            }
            Verdict::Act(s) => self.isolate_if_down(who, &s),
        }
    }

    fn in_service(&self, who: &AccountId) -> bool {
        self.state
            .get(who)
            .is_some_and(|s| s.session == SessionState::Active)
            && self
                .entry(who)
                .is_ok_and(|e| matches!(e.state, PlanState::Active))
    }

    /// Apply `signal`, remembering an account it took out of service. Its lane is blocked by the
    /// next [`block_isolated`](Self::block_isolated), together with the others.
    fn isolate_if_down(&mut self, who: &AccountId, signal: &Signal) -> Result<(), FleetError> {
        self.apply_signal(who, signal)?;
        let now = self.state[who].session;
        if matches!(now, SessionState::Failover | SessionState::Quarantined) {
            self.health.forget(who);
            self.to_block.push(who.clone());
            self.isolated.push((who.clone(), now));
        }
        Ok(())
    }

    /// Block the lanes of all accounts isolated since the last call, in one push.
    fn block_isolated(&mut self) -> Result<(), FleetError> {
        let who = std::mem::take(&mut self.to_block);
        self.kill_lanes_if_configured(&who)
    }

    /// Weigh everything the local gateways reported since the last call. Returns the accounts
    /// that were isolated without an operator's command, each once.
    ///
    /// # Errors
    /// [`FleetError::Journal`] if the journal cannot be written.
    pub fn pump_health(&mut self) -> Result<Vec<(AccountId, SessionState)>, FleetError> {
        let r = self.weigh_all();
        self.block_isolated().and(r)?;
        if self.log.len() > LOG_MAX {
            self.log.drain(..self.log.len() - LOG_MAX / 2);
        }
        Ok(std::mem::take(&mut self.isolated))
    }

    fn weigh_all(&mut self) -> Result<(), FleetError> {
        for who in std::mem::take(&mut self.portless) {
            if self.in_service(&who) {
                let kind = NetFailKind::Unreachable;
                self.isolate_if_down(&who, &Signal::NetFail { kind })?;
            }
        }
        self.weigh_traffic()
    }

    fn weigh_traffic(&mut self) -> Result<(), FleetError> {
        let results = self
            .gateway
            .as_ref()
            .map(|(g, _)| g.drain())
            .unwrap_or_default();
        for (who, signal) in results {
            self.weigh(&AccountId(who), &signal)?;
        }
        Ok(())
    }

    /// Result of a proxy check made outside this process. What the gateways saw of that same
    /// check is weighed first, so a 429 they noticed explains the failure (F2).
    ///
    /// # Errors
    /// Like [`on_health`](Self::on_health).
    pub fn on_probe(&mut self, who: &AccountId, signal: &Signal) -> Result<(), FleetError> {
        let r = self.weigh_traffic();
        self.on_health(who, signal).and(r)
    }

    /// Record one probation health check for a quarantined or failed-over account.
    ///
    /// # Errors
    /// [`FleetError::UnknownAccount`], or [`FleetError::Journal`] if the journal cannot be written.
    pub fn on_check(
        &mut self,
        who: &AccountId,
        result: CheckResult,
    ) -> Result<ProbationEvent, FleetError> {
        let now = self.now();
        self.guard.maybe_recover(now);
        let profile = self.entry(who)?.profile.clone();
        let st = self
            .state
            .get_mut(who)
            .ok_or_else(|| FleetError::UnknownAccount(who.clone()))?;
        if st.session == SessionState::Active {
            return Ok(ProbationEvent::None);
        }
        if st.release_pending {
            self.try_activate(who)?;
            return Ok(ProbationEvent::None);
        }
        let cfg = ProbationConfig::from_profile(&profile, PROBATION_CLEAN_CHECKS, PROBATION_MIN_MS);
        let prob = st.probation.get_or_insert_with(|| Probation::new(cfg, now));
        let event = prob.record(result, now);
        if event == ProbationEvent::Passed {
            st.probation = None;
            st.release_pending = true;
            self.log.push(format!("{}: probation passed", who.0));
            self.try_activate(who)?;
        }
        Ok(event)
    }

    /// Detect a dead-man expiry (every lane silently open) and re-push the current rules.
    /// Returns whether a repair was attempted.
    ///
    /// # Errors
    /// Never today; reserved for journal failures.
    pub fn reconcile(&mut self) -> Result<bool, FleetError> {
        let mut did = false;
        if !self.backend.armed() {
            self.log
                .push("dead-man expired: rules were removed, re-pushing now".into());
            if let Err(e) = self.backend.resync() {
                self.log.push(format!("resync failed: {e}"));
            }
            did = true;
        }
        // A dead account whose kill failed earlier is still leaking: try again.
        let pending: Vec<AccountId> = self
            .plan
            .entries
            .iter()
            .filter(|e| {
                let st = &self.state[&e.id];
                e.lane.is_some()
                    && e.profile.killswitch != ProfileKillMode::Off
                    && !st.blocked
                    && matches!(
                        st.session,
                        SessionState::Failover | SessionState::Quarantined
                    )
            })
            .map(|e| e.id.clone())
            .collect();
        did |= !pending.is_empty();
        self.kill_lanes_if_configured(&pending)?;
        Ok(did)
    }

    /// Release the lane first; only a released (or never blocked) account becomes Active.
    fn try_activate(&mut self, who: &AccountId) -> Result<(), FleetError> {
        self.release_lanes(std::slice::from_ref(who))?;
        let blocked = self.state.get(who).is_some_and(|s| s.blocked);
        if blocked {
            return Ok(());
        }
        if let Some(st) = self.state.get_mut(who) {
            st.release_pending = false;
            st.session = SessionState::Active;
        }
        self.update_pause();
        Ok(())
    }

    /// EXCLUDED accounts whose lane is known are blocked hard (same single sublayer and weight
    /// as any lane BLOCK, below every PERMIT, so Control/media bypass still wins). Without a
    /// lane there is nothing to target: the account is reported, never silently "protected".
    fn block_excluded(&mut self) -> Result<(), FleetError> {
        let todo: Vec<(AccountId, Option<Lane>, bool)> = self
            .plan
            .entries
            .iter()
            .filter(|e| matches!(e.state, PlanState::Excluded(_)))
            .map(|e| (e.id.clone(), e.lane.clone(), e.locked))
            .collect();
        let mut blocks = Vec::new();
        for (who, lane, locked) in todo {
            match lane {
                Some(lane) => blocks.push(lane_block(&who, &lane, locked)),
                None => self.log.push(format!(
                    "{}: EXCLUDED nhưng chưa có IP nên không chặn được lưu lượng của nó",
                    who.0
                )),
            }
        }
        for (who, r) in self.block_lanes(&blocks) {
            match r {
                Ok(()) => {
                    self.log
                        .push(format!("{}: EXCLUDED, đã chặn cứng lane", who.0));
                    self.journal_append("lane.exclude", serde_json_value(&who.0))?;
                }
                Err(e) => self
                    .log
                    .push(format!("{}: exclude-block failed: {e}", who.0)),
            }
        }
        Ok(())
    }

    /// Block all of `blocks` in one push. When that fails, one lane at a time: a single lane the
    /// system refuses must not leave the others open.
    fn block_lanes(&mut self, blocks: &[LaneBlock]) -> Vec<(AccountId, Result<(), String>)> {
        let ids: Vec<AccountId> = blocks.iter().map(|b| b.account.clone()).collect();
        let done = in_one_push(blocks, |b| self.backend.update_lanes(b, &[]));
        let out: Vec<_> = ids.into_iter().zip(done).collect();
        for (who, _) in out.iter().filter(|(_, r)| r.is_ok()) {
            if let Some(st) = self.state.get_mut(who) {
                st.blocked = true;
            }
        }
        out
    }

    fn kill_lanes_if_configured(&mut self, who: &[AccountId]) -> Result<(), FleetError> {
        let mut blocks: Vec<LaneBlock> = Vec::new();
        for who in who {
            let (mode, lane, locked) = {
                let e = self.entry(who)?;
                (e.profile.killswitch, e.lane.clone(), e.locked)
            };
            if mode == ProfileKillMode::Off || self.state[who].blocked {
                continue;
            }
            match lane {
                Some(lane) => blocks.push(lane_block(who, &lane, locked)),
                None => self
                    .log
                    .push(format!("{}: no safe lane, account is UNPROTECTED", who.0)),
            }
        }
        for (who, r) in self.block_lanes(&blocks) {
            match r {
                Ok(()) => {
                    self.kill_order.push(who.clone());
                    self.journal_append("lane.kill", serde_json_value(&who.0))?;
                }
                Err(e) => self.log.push(format!("{}: kill failed: {e}", who.0)),
            }
        }
        Ok(())
    }

    /// Release the lanes of `who` that are blocked, in the given order and in one push.
    fn release_lanes(&mut self, who: &[AccountId]) -> Result<(), FleetError> {
        // an EXCLUDED account stays blocked until the operator changes the plan
        let todo: Vec<AccountId> = who
            .iter()
            .filter(|w| self.state.get(w).is_some_and(|s| s.blocked))
            .filter(|w| {
                !self
                    .plan
                    .entries
                    .iter()
                    .any(|e| &e.id == *w && matches!(e.state, PlanState::Excluded(_)))
            })
            .cloned()
            .collect();
        let done = in_one_push(&todo, |ids| self.backend.update_lanes(&[], ids));
        for (who, r) in todo.iter().zip(done) {
            match r {
                Ok(()) => {
                    if let Some(st) = self.state.get_mut(who) {
                        st.blocked = false;
                    }
                    self.kill_order.retain(|a| a != who);
                    self.journal_append("lane.release", serde_json_value(&who.0))?;
                }
                Err(e) => self.log.push(format!("{}: release failed: {e}", who.0)),
            }
        }
        Ok(())
    }

    fn update_pause(&mut self) {
        let total = u32::try_from(self.state.len()).unwrap_or(u32::MAX);
        let dead = u32::try_from(
            self.state
                .values()
                .filter(|s| {
                    matches!(
                        s.session,
                        SessionState::Failover | SessionState::Quarantined
                    )
                })
                .count(),
        )
        .unwrap_or(u32::MAX);
        let cap = BlastRadiusCap {
            threshold_pct: self.plan.policy.blast.threshold_pct,
        };
        let verdict = cap.check(dead, total);
        let paused = verdict != BlastVerdict::Ok;
        if paused != self.paused {
            self.log.push(format!(
                "pool {}: {dead}/{total} dead ({verdict:?})",
                if paused { "PAUSED" } else { "resumed" }
            ));
        }
        self.paused = paused;
    }

    /// The backend, e.g. to renew its dead-man lease.
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Whether the blast cap has paused the pool.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// Concurrency the account may use now: profile base × canary brake × probation ramp, zero
    /// while the pool is paused, the account is not recovering, or its ASN is isolated.
    #[must_use]
    pub fn allowed_concurrency(&self, who: &AccountId) -> u32 {
        let Some(entry) = self.plan.entries.iter().find(|e| &e.id == who) else {
            return 0;
        };
        let Some(st) = self.state.get(who) else {
            return 0;
        };
        if self.paused || self.isolator.is_isolated(entry.asn, self.now()) {
            return 0;
        }
        let base = entry.profile.concurrency_base;
        let base = match (&st.session, &st.probation) {
            (SessionState::Active, _) => base,
            (_, Some(p)) => p.effective_concurrency(base),
            _ => return 0,
        };
        ConcurrencyController {
            base,
            brake: self.guard.current_brake(),
        }
        .effective()
    }

    /// One row per account, in plan order.
    #[must_use]
    pub fn status(&self) -> Vec<StatusRow> {
        self.plan
            .entries
            .iter()
            .map(|e| {
                let st = &self.state[&e.id];
                StatusRow {
                    account: e.id.clone(),
                    state: st.session,
                    lane_blocked: st.blocked,
                    probation_pct: st.probation.as_ref().map(Probation::concurrency_pct),
                }
            })
            .collect()
    }

    /// Install the function that rebuilds the plan from the files on disk.
    pub fn set_reloader(&mut self, r: Reloader) {
        self.reloader = Some(r);
    }

    /// Re-read the config and apply the change of **one** account (its proxy, region, lane and
    /// profile) to the running fleet, leaving every other account, its state and its lane
    /// untouched. A blocked lane is moved: the old block is released, the new lane is blocked.
    ///
    /// Refused (nothing changes) when the new config leaves the account without a safe lane, makes
    /// any other account worse, or the old block cannot be released.
    ///
    /// # Errors
    /// [`FleetError::UnknownAccount`], or [`FleetError::Backend`] with the reason it was refused.
    pub fn reload_account(&mut self, who: &AccountId) -> Result<String, FleetError> {
        let reloader = self
            .reloader
            .as_ref()
            .ok_or_else(|| FleetError::Backend("không có bộ nạp lại cấu hình".into()))?;
        let new_plan = reloader().map_err(FleetError::Backend)?;
        let idx = self
            .plan
            .entries
            .iter()
            .position(|e| &e.id == who)
            .ok_or_else(|| FleetError::UnknownAccount(who.clone()))?;
        let new_entry = new_plan
            .entries
            .iter()
            .find(|e| &e.id == who)
            .ok_or_else(|| FleetError::UnknownAccount(who.clone()))?
            .clone();
        if new_entry.lane.is_none() {
            return Err(FleetError::Backend(format!(
                "{}: cấu hình mới không có làn an toàn ({}); giữ nguyên cấu hình cũ",
                who.0,
                new_entry.issues.join("; ")
            )));
        }
        for old in &self.plan.entries {
            if &old.id == who {
                continue;
            }
            let worse = new_plan
                .entries
                .iter()
                .find(|n| n.id == old.id)
                .is_some_and(|n| n.issues.len() > old.issues.len());
            if worse {
                return Err(FleetError::Backend(format!(
                    "{}: cấu hình mới làm xấu đi tài khoản {} (ví dụ trùng làn); giữ nguyên cấu hình cũ",
                    who.0, old.id.0
                )));
            }
        }
        if self.state.get(who).is_some_and(|s| s.blocked) {
            // an EXCLUDED account that now has a proper lane is allowed to leave its hard block
            let old_state = self.plan.entries[idx].state.clone();
            if matches!(old_state, PlanState::Excluded(_)) && new_entry.state == PlanState::Active {
                self.plan.entries[idx].state = PlanState::Active;
            }
            self.release_lanes(std::slice::from_ref(who))?;
            if self.state.get(who).is_some_and(|s| s.blocked) {
                self.plan.entries[idx].state = old_state;
                return Err(FleetError::Backend(format!(
                    "{}: không gỡ được khóa làn cũ; giữ nguyên cấu hình cũ",
                    who.0
                )));
            }
        }
        self.plan.entries[idx] = new_entry;
        self.health.forget(who); // the old proxy's record says nothing about the new one
        self.sync_gateway(who);
        let dead = matches!(
            self.state[who].session,
            SessionState::Failover | SessionState::Quarantined
        );
        if dead {
            self.kill_lanes_if_configured(std::slice::from_ref(who))?;
        }
        let lane = self.plan.entries[idx]
            .lane
            .as_ref()
            .map(|l| format!("{}:{}", l.ip, l.port));
        let msg = format!("{}: reloaded, lane {}", who.0, lane.unwrap_or_default());
        self.log.push(msg.clone());
        Ok(msg)
    }

    /// Attach the local gateways (one `127.0.0.1:<port>` per ACTIVE account) and open them.
    /// An account whose gateway cannot be opened is reported in the log, never silently skipped.
    pub fn attach_gateway(&mut self, root: &std::path::Path) {
        self.gateway = Some((Gateway::default(), root.to_path_buf()));
        let ids: Vec<AccountId> = self.plan.entries.iter().map(|e| e.id.clone()).collect();
        for id in ids {
            self.sync_gateway(&id);
        }
    }

    /// Open, re-point or close one account's gateway to match the plan.
    fn sync_gateway(&mut self, who: &AccountId) {
        let Some((gw, root)) = self.gateway.as_mut() else {
            return;
        };
        let Some(e) = self.plan.entries.iter().find(|e| &e.id == who) else {
            return;
        };
        let up = match (&e.state, &e.lane) {
            (PlanState::Active, Some(lane)) => {
                Upstream::from_url(&e.account.proxy_url, lane.ip, lane.port)
            }
            _ => {
                gw.close(&who.0);
                return;
            }
        };
        let failed = |m| format!("{}: không mở được cổng cục bộ: {m}", who.0);
        let line = match up.map(|u| gw.open(root, &who.0, u)) {
            Ok(Ok(port)) => format!("{}: cổng cục bộ 127.0.0.1:{port}", who.0),
            Ok(Err(m)) => {
                self.portless.push(who.clone());
                failed(m)
            }
            // a scheme the gateway cannot speak: the lane itself still works without it
            Err(m) => failed(m),
        };
        self.log.push(line);
    }

    /// Local port of each account's gateway (empty when none is attached).
    #[must_use]
    pub fn local_ports(&self) -> HashMap<String, u16> {
        self.gateway
            .as_ref()
            .map(|(g, _)| g.ports())
            .unwrap_or_default()
    }

    /// Whether the backend's rules are currently in force.
    #[must_use]
    pub fn armed(&self) -> bool {
        self.backend.armed()
    }

    /// Failed-over or quarantined accounts with their group (`ungrouped` if none).
    #[must_use]
    pub fn dead_accounts(&self) -> Vec<(AccountId, String)> {
        self.plan
            .entries
            .iter()
            .filter(|e| {
                matches!(
                    self.state[&e.id].session,
                    SessionState::Failover | SessionState::Quarantined
                )
            })
            .map(|e| {
                (
                    e.id.clone(),
                    e.account
                        .group
                        .clone()
                        .unwrap_or_else(|| "ungrouped".to_owned()),
                )
            })
            .collect()
    }

    /// Every account with region, masked endpoint, lane IP and live state.
    #[must_use]
    pub fn account_details(&self) -> Vec<AccountDetail> {
        let ports = self.local_ports();
        self.plan
            .entries
            .iter()
            .map(|e| {
                let st = &self.state[&e.id];
                AccountDetail {
                    id: e.id.clone(),
                    group: e
                        .account
                        .group
                        .clone()
                        .unwrap_or_else(|| "ungrouped".to_owned()),
                    region_code: e.account.region.code(),
                    endpoint: proxy_endpoint(&e.account.proxy_url),
                    ip: e.lane.as_ref().map(|l| l.ip),
                    state: st.session,
                    lane_blocked: st.blocked,
                    locked: e.locked,
                    plan_state: match e.state {
                        PlanState::Active if self.plan.lab && e.account.sample => "lab",
                        PlanState::Active => "active",
                        PlanState::Excluded(_) => "excluded",
                        PlanState::Sample => "sample",
                    },
                    exclude_reason: match &e.state {
                        PlanState::Excluded(r) => Some(r.clone()),
                        _ => None,
                    },
                    local_port: ports.get(&e.id.0).copied(),
                }
            })
            .collect()
    }

    /// Summary per operator group, sorted by group name.
    #[must_use]
    pub fn group_status(&self) -> Vec<GroupRow> {
        let mut map: std::collections::BTreeMap<String, GroupRow> =
            std::collections::BTreeMap::new();
        for e in &self.plan.entries {
            if e.state == PlanState::Sample {
                continue; // templates never count
            }
            let name = e
                .account
                .group
                .clone()
                .unwrap_or_else(|| "ungrouped".to_owned());
            let row = map.entry(name.clone()).or_insert(GroupRow {
                group: name,
                accounts: 0,
                active: 0,
                dead: 0,
            });
            row.accounts += 1;
            if matches!(e.state, PlanState::Excluded(_)) {
                continue; // parked: counted as an account, never as active
            }
            match self.state[&e.id].session {
                SessionState::Active => row.active += 1,
                SessionState::Failover | SessionState::Quarantined => row.dead += 1,
                _ => {}
            }
        }
        map.into_values().collect()
    }

    /// Operational log (newest last).
    #[must_use]
    pub fn log(&self) -> &[String] {
        &self.log
    }

    /// One-touch rollback: release every killed lane newest-first, then remove the bypass.
    ///
    /// # Errors
    /// [`FleetError::Backend`] if the final removal fails, [`FleetError::Journal`] on journal errors.
    pub fn shutdown(&mut self) -> Result<(), FleetError> {
        if let Some((g, _)) = self.gateway.as_mut() {
            g.stop_all();
        }
        let newest_first: Vec<AccountId> = self.kill_order.iter().rev().cloned().collect();
        self.release_lanes(&newest_first)?;
        self.backend.remove_all().map_err(FleetError::Backend)?;
        self.journal_append("fleet.shutdown", serde_json::Value::Null)?;
        Ok(())
    }
}

fn serde_json_value<T: serde::Serialize>(v: T) -> serde_json::Value {
    serde_json::to_value(v).unwrap_or(serde_json::Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipplane_domain::accounts_loader::{parse_accounts, Asn};
    use ipplane_domain::clock::ManualClock;
    use ipplane_domain::error::{NetFailKind, Quorum, Signal};
    use ipplane_domain::probation::CheckResult;
    use ipplane_domain::session_state::SessionState;
    use ipplane_domain::sweep::TAG_PREFIX;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use crate::policy_loader::{parse_policy, parse_presets};

    const POLICY: &str = include_str!("../../../policy.toml");
    const PRESETS: &str = include_str!("../../../presets.toml");
    const ACCOUNTS: &str = include_str!("../../../docs/accounts.yaml");

    /// The shipped file marks its five entries `sample: true`; most tests want them live.
    fn accounts_active() -> String {
        ACCOUNTS.replace("sample: true", "sample: false")
    }

    #[derive(Clone, Default)]
    struct Fake {
        events: Arc<Mutex<Vec<String>>>,
        fail_kill: Arc<Mutex<Vec<String>>>,
        fail_release: Arc<Mutex<Vec<String>>>,
        expired: Arc<Mutex<bool>>,
        fail_guard: Arc<Mutex<bool>>,
        /// Number of lane changes pushed to the system, whatever their size.
        pushes: Arc<Mutex<usize>>,
    }

    impl Fake {
        fn events(&self) -> Vec<String> {
            self.events.lock().unwrap().clone()
        }
    }

    impl FleetBackend for Fake {
        fn update_lanes(&mut self, add: &[LaneBlock], remove: &[AccountId]) -> Result<(), String> {
            *self.pushes.lock().unwrap() += 1;
            let bad = self.fail_kill.lock().unwrap().clone();
            if add.iter().any(|b| bad.contains(&b.account.0)) {
                return Err("boom".into());
            }
            let bad = self.fail_release.lock().unwrap().clone();
            if remove.iter().any(|a| bad.contains(&a.0)) {
                return Err("release boom".into());
            }
            remove.iter().try_for_each(|a| self.release_lane(a))?;
            add.iter().try_for_each(|b| self.kill_lane(b))
        }
        fn install_bypass(&mut self, bypass: &BypassSet) -> Result<(), String> {
            self.events
                .lock()
                .unwrap()
                .push(format!("bypass:{}", bypass.cidrs().len()));
            Ok(())
        }
        fn kill_lane(&mut self, block: &LaneBlock) -> Result<(), String> {
            if self.fail_kill.lock().unwrap().contains(&block.account.0) {
                return Err("boom".into());
            }
            self.events
                .lock()
                .unwrap()
                .push(format!("kill:{}", block.account.0));
            Ok(())
        }
        fn release_lane(&mut self, account: &AccountId) -> Result<(), String> {
            if self.fail_release.lock().unwrap().contains(&account.0) {
                return Err("release boom".into());
            }
            self.events
                .lock()
                .unwrap()
                .push(format!("release:{}", account.0));
            Ok(())
        }
        fn remove_all(&mut self) -> Result<(), String> {
            self.events.lock().unwrap().push("remove_all".into());
            Ok(())
        }
        fn guard_apps(&mut self, apps: &[String]) -> Result<(), String> {
            if *self.fail_guard.lock().unwrap() {
                return Err("guard boom".into());
            }
            let e = format!("guard:{}", apps.join(","));
            self.events.lock().unwrap().push(e);
            Ok(())
        }
        fn armed(&self) -> bool {
            !*self.expired.lock().unwrap()
        }
        fn resync(&mut self) -> Result<(), String> {
            *self.expired.lock().unwrap() = false;
            self.events.lock().unwrap().push("resync".into());
            Ok(())
        }
    }

    fn config(accounts_yaml: &str) -> FleetConfig {
        let accounts = parse_accounts(accounts_yaml).unwrap();
        // give every account its own documentation-range IP so lanes are valid and distinct
        let resolved = accounts
            .iter()
            .enumerate()
            .map(|(i, a)| {
                (
                    a.id.clone(),
                    format!("203.0.113.{}", i + 10).parse().unwrap(),
                )
            })
            .collect();
        FleetConfig {
            accounts,
            presets: parse_presets(PRESETS).unwrap(),
            policy: parse_policy(POLICY).unwrap(),
            resolved,
        }
    }

    fn id(s: &str) -> AccountId {
        AccountId(s.into())
    }

    fn running() -> (Fleet<Fake>, Fake, ManualClock) {
        let cfg = config(&accounts_active());
        let plan = FleetPlan::build(&cfg).unwrap();
        let fake = Fake::default();
        let clock = ManualClock::new(1_000_000);
        let fleet = Fleet::start(plan, fake.clone(), Arc::new(clock.clone()), None).unwrap();
        (fleet, fake, clock)
    }

    fn netfail() -> Signal {
        Signal::NetFail {
            kind: NetFailKind::Timeout,
        }
    }

    fn row<'a>(rows: &'a [StatusRow], who: &str) -> &'a StatusRow {
        rows.iter().find(|r| r.account.0 == who).unwrap()
    }

    // ---------- leak guard ----------

    #[test]
    fn the_leak_guard_reports_what_the_backend_really_did() {
        let (mut fleet, fake, _) = running();
        let app = || vec!["C:/chrome.exe".to_owned()];
        assert!(matches!(fleet.leak_guard(), LeakGuard::Off(_)));
        fleet.enable_leak_guard(&app());
        assert_eq!(fleet.leak_guard(), &LeakGuard::On(1));
        assert!(fake.events().contains(&"guard:C:/chrome.exe".to_owned()));

        let (mut fleet, fake, _) = running();
        *fake.fail_guard.lock().unwrap() = true;
        fleet.enable_leak_guard(&app());
        assert_eq!(fleet.leak_guard(), &LeakGuard::Off("guard boom".into()));
        assert!(fleet.log().iter().any(|l| l.contains("guard boom")));

        let (mut fleet, fake, _) = running();
        fleet.enable_leak_guard(&[]);
        assert!(matches!(fleet.leak_guard(), LeakGuard::Off(_)));
        assert!(!fake.events().iter().any(|e| e.starts_with("guard")));
    }

    // ---------- plan / dry-run ----------

    #[test]
    fn plan_resolves_profiles_and_lanes_for_every_account() {
        let plan = FleetPlan::build(&config(&accounts_active())).unwrap();
        assert_eq!(plan.entries.len(), 5);
        assert!(plan.issues().is_empty(), "{:?}", plan.issues());
        let uk = plan.entries.iter().find(|e| e.id.0 == "acc_uk_01").unwrap();
        assert_eq!(uk.profile_name, "island");
        assert!(uk.locked && uk.lane.is_some());
        assert_eq!(plan.entries[1].profile_name, "standard");
    }

    // ---------- sample / excluded / partial ----------

    fn yaml_with(extra: &str) -> String {
        format!("accounts:\n  - {{id: a_ok, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h1.example:1080\"}}\n  - {{id: b_ok, region: Ca, locked_region: false, asn: 2, proxy_url: \"socks5://h2.example:1080\"}}\n{extra}")
    }

    #[test]
    fn sample_accounts_are_never_an_issue_never_counted_and_never_blocked() {
        let y = yaml_with("  - {id: acc_uk_demo, region: Uk, locked_region: true, asn: 3, proxy_url: \"socks5://residential-uk.example:1080\", sample: true}\n");
        let mut cfg = config(&y);
        cfg.resolved.remove(&id("acc_uk_demo"));
        let plan = FleetPlan::build(&cfg).unwrap();
        assert_eq!(plan.entries[2].state, PlanState::Sample);
        assert!(plan.issues().is_empty(), "{:?}", plan.issues());
        assert_eq!(plan.active().len(), 2);
        let fake = Fake::default();
        let fleet = Fleet::start(plan, fake.clone(), Arc::new(ManualClock::new(1)), None).unwrap();
        assert_eq!(fake.events(), vec!["bypass:4"], "no rule for a sample");
        assert_eq!(
            fleet.group_status().iter().map(|g| g.accounts).sum::<u32>(),
            2
        );
    }

    #[test]
    fn excluded_account_with_a_known_lane_is_hard_blocked_and_stays_blocked() {
        let y = yaml_with("  - {id: parked, region: Us, locked_region: false, asn: 3, proxy_url: \"socks5://h3.example:1080\", exclude: true}\n");
        let plan = FleetPlan::build(&config(&y)).unwrap();
        assert!(matches!(plan.entries[2].state, PlanState::Excluded(_)));
        let fake = Fake::default();
        let mut fleet =
            Fleet::start(plan, fake.clone(), Arc::new(ManualClock::new(1)), None).unwrap();
        assert!(
            fake.events()
                .iter()
                .any(|e| e.contains("kill") && e.contains("parked")),
            "{:?}",
            fake.events()
        );
        // an operator "clean" check must not lift the block of a parked account
        let _ = fleet.on_check(&id("parked"), CheckResult::Clean);
        assert!(
            !fake.events().iter().any(|e| e.starts_with("release")),
            "{:?}",
            fake.events()
        );
    }

    #[test]
    fn partial_mode_excludes_unsafe_accounts_without_a_lane_and_says_it_cannot_block_them() {
        let mut cfg = config(&yaml_with(""));
        cfg.resolved.remove(&id("b_ok"));
        let mut plan = FleetPlan::build(&cfg).unwrap();
        assert_eq!(plan.issues().len(), 1, "fail-closed by default");
        assert_eq!(plan.exclude_unsafe(), 1);
        assert!(plan.issues().is_empty());
        assert_eq!(plan.active().len(), 1);
        let fake = Fake::default();
        let fleet = Fleet::start(plan, fake.clone(), Arc::new(ManualClock::new(1)), None).unwrap();
        assert!(fleet
            .log()
            .iter()
            .any(|l| l.contains("b_ok") && l.contains("không chặn được")));
        assert_eq!(
            fake.events(),
            vec!["bypass:4"],
            "no IP, so no rule can be written"
        );
    }

    #[test]
    fn partial_run_then_shutdown_leaves_no_rule_behind() {
        let y = yaml_with("  - {id: parked, region: Us, locked_region: false, asn: 3, proxy_url: \"socks5://h3.example:1080\", exclude: true}\n");
        let mut cfg = config(&y);
        cfg.resolved.remove(&id("b_ok"));
        let mut plan = FleetPlan::build(&cfg).unwrap();
        assert_eq!(plan.exclude_unsafe(), 1);
        let fake = Fake::default();
        let mut fleet =
            Fleet::start(plan, fake.clone(), Arc::new(ManualClock::new(1)), None).unwrap();
        let kills = fake
            .events()
            .iter()
            .filter(|e| e.starts_with("kill:"))
            .count();
        assert_eq!(
            kills, 1,
            "only the parked account with a known lane is hard-blocked"
        );
        fleet.shutdown().unwrap();
        let ev = fake.events();
        // the hard block of a parked account is removed by remove_all (WFP: every IppLane filter)
        assert_eq!(ev.last().map(String::as_str), Some("remove_all"));
    }

    #[test]
    fn gateways_open_only_for_active_accounts_and_close_on_shutdown() {
        let _ports = crate::local_proxy::tests_support::gateway_ports();
        let y = yaml_with("  - {id: parked, region: Us, locked_region: false, asn: 3, proxy_url: \"socks5://h3.example:1080\", exclude: true}\n  - {id: acc_uk_demo, region: Uk, locked_region: true, asn: 4, proxy_url: \"socks5://u.example:1080\", sample: true}\n");
        let plan = FleetPlan::build(&config(&y)).unwrap();
        let fake = Fake::default();
        let mut fleet =
            Fleet::start(plan, fake.clone(), Arc::new(ManualClock::new(1)), None).unwrap();
        let d = tempfile::tempdir().unwrap();
        fleet.attach_gateway(d.path());
        let ports = fleet.local_ports();
        let mut ids: Vec<&str> = ports.keys().map(String::as_str).collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            ["a_ok", "b_ok"],
            "no port for the parked or the sample account"
        );
        let rows = fleet.account_details();
        assert_eq!(
            rows.iter().find(|r| r.id.0 == "a_ok").unwrap().local_port,
            Some(ports["a_ok"])
        );
        assert_eq!(
            rows.iter().find(|r| r.id.0 == "parked").unwrap().local_port,
            None
        );
        let p = ports["a_ok"];
        assert!(std::net::TcpStream::connect(("127.0.0.1", p)).is_ok());
        fleet.shutdown().unwrap();
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], p)),
                Duration::from_millis(300)
            )
            .is_err(),
            "closed after shutdown"
        );
    }

    // ---------- lanes in batches ----------

    fn ids(fleet: &Fleet<Fake>) -> Vec<String> {
        fleet.status().into_iter().map(|r| r.account.0).collect()
    }

    fn blocked(fleet: &Fleet<Fake>) -> usize {
        fleet.status().iter().filter(|r| r.lane_blocked).count()
    }

    #[test]
    fn accounts_that_fail_together_are_blocked_in_one_push() {
        let (mut fleet, fake, _) = running();
        fleet.portless = ids(&fleet)[1..4].iter().map(|a| id(a)).collect();
        assert_eq!(fleet.pump_health().unwrap().len(), 3);
        assert_eq!(blocked(&fleet), 3);
        assert_eq!(*fake.pushes.lock().unwrap(), 1);
    }

    #[test]
    fn failed_blocks_are_retried_together_and_released_together() {
        let (mut fleet, fake, _) = running();
        let all = ids(&fleet);
        *fake.fail_kill.lock().unwrap() = all.clone();
        for a in &all[..3] {
            fleet.on_signal(&id(a), &netfail()).unwrap();
        }
        assert_eq!(blocked(&fleet), 0);
        fake.fail_kill.lock().unwrap().clear();
        *fake.pushes.lock().unwrap() = 0;
        assert!(fleet.reconcile().unwrap());
        assert_eq!((blocked(&fleet), *fake.pushes.lock().unwrap()), (3, 1));
        fleet.shutdown().unwrap();
        assert_eq!((blocked(&fleet), *fake.pushes.lock().unwrap()), (0, 2));
    }

    #[test]
    fn one_lane_that_cannot_be_blocked_does_not_open_the_others() {
        let (mut fleet, fake, _) = running();
        let all = ids(&fleet);
        *fake.fail_kill.lock().unwrap() = vec![all[2].clone()];
        fleet.portless = all[1..4].iter().map(|a| id(a)).collect();
        fleet.pump_health().unwrap();
        let rows = fleet.status();
        assert!(row(&rows, &all[1]).lane_blocked && row(&rows, &all[3]).lane_blocked);
        assert!(!row(&rows, &all[2]).lane_blocked);
        assert!(fleet.log().iter().any(|l| l.contains("kill failed: boom")));
    }

    #[test]
    fn excluded_lanes_are_blocked_in_one_push() {
        let y = yaml_with("  - {id: p1, region: Us, locked_region: false, asn: 3, proxy_url: \"socks5://h3.example:1080\", exclude: true}\n  - {id: p2, region: Us, locked_region: false, asn: 4, proxy_url: \"socks5://h4.example:1080\", exclude: true}\n");
        let plan = FleetPlan::build(&config(&y)).unwrap();
        let fake = Fake::default();
        let fleet = Fleet::start(plan, fake.clone(), Arc::new(ManualClock::new(1)), None).unwrap();
        assert_eq!((blocked(&fleet), *fake.pushes.lock().unwrap()), (2, 1));
    }

    // ---------- health of real traffic ----------

    /// `n` results 15 s apart for each of `who`; returns what was isolated on the way.
    fn feed(
        fleet: &mut Fleet<Fake>,
        clock: &ManualClock,
        n: usize,
        who: &[(&str, Signal)],
    ) -> Vec<(String, SessionState)> {
        let mut out = Vec::new();
        for _ in 0..n {
            clock.advance(15_000);
            for (a, s) in who {
                fleet.on_health(&id(a), s).unwrap();
            }
            out.extend(
                fleet
                    .pump_health()
                    .unwrap()
                    .into_iter()
                    .map(|(a, s)| (a.0, s)),
            );
        }
        out
    }

    #[test]
    fn lasting_failures_isolate_only_that_account_and_are_told_once() {
        let (mut fleet, fake, clock) = running();
        let gone = feed(
            &mut fleet,
            &clock,
            6,
            &[("acc_us_01", netfail()), ("acc_ca_01", Signal::Healthy)],
        );
        assert_eq!(gone, [("acc_us_01".to_owned(), SessionState::Failover)]);
        let rows = fleet.status();
        assert!(row(&rows, "acc_us_01").lane_blocked);
        assert_eq!(row(&rows, "acc_ca_01").state, SessionState::Active);
        assert_eq!(
            fake.events()
                .iter()
                .filter(|e| e.starts_with("kill:"))
                .count(),
            1
        );
    }

    #[test]
    fn f4_lasting_failures_quarantine_a_locked_account_in_place() {
        let (mut fleet, _, clock) = running();
        let gone = feed(&mut fleet, &clock, 6, &[("acc_uk_01", netfail())]);
        assert_eq!(gone, [("acc_uk_01".to_owned(), SessionState::Quarantined)]);
    }

    #[test]
    fn f2_a_throttled_proxy_brakes_and_never_fails_over() {
        let (mut fleet, _, clock) = running();
        let hit = Signal::Throttle {
            retry_after: None,
            hit_count: 1,
        };
        let gone = feed(
            &mut fleet,
            &clock,
            20,
            &[("acc_us_01", hit), ("acc_us_01", netfail())],
        );
        assert_eq!(gone, []);
        assert_eq!(
            row(&fleet.status(), "acc_us_01").state,
            SessionState::Active
        );
        assert!(fleet.log().iter().any(|l| l.contains("throttled")));
    }

    #[test]
    fn an_outage_of_this_machine_isolates_nobody() {
        let (mut fleet, _, clock) = running();
        let all: Vec<String> = fleet.status().into_iter().map(|r| r.account.0).collect();
        let failing: Vec<(&str, Signal)> = all.iter().map(|a| (a.as_str(), netfail())).collect();
        assert_eq!(feed(&mut fleet, &clock, 20, &failing), []);
        assert!(fleet.log().iter().any(|l| l.contains("mạng của máy")));
        assert!(fleet.log().len() < 3_000);
    }

    #[test]
    fn traffic_through_a_dead_proxy_isolates_its_account() {
        let _ports = crate::local_proxy::tests_support::gateway_ports();
        let dead = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let (mut fleet, _, clock) = running();
        let i = fleet
            .plan
            .entries
            .iter()
            .position(|e| e.id.0 == "acc_us_01")
            .unwrap();
        let lane = fleet.plan.entries[i].lane.as_mut().unwrap();
        (lane.ip, lane.port) = ("127.0.0.1".parse().unwrap(), dead);
        let d = tempfile::tempdir().unwrap();
        fleet.attach_gateway(d.path());
        let port = fleet.local_ports()["acc_us_01"];
        let mut gone = Vec::new();
        for _ in 0..3 {
            clock.advance(15_000);
            let _ = crate::local_proxy::check_local_port(port, Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(50));
            gone.extend(fleet.pump_health().unwrap());
        }
        assert_eq!(gone, [(id("acc_us_01"), SessionState::Failover)]);
    }

    #[test]
    fn an_account_whose_local_port_cannot_open_is_isolated_at_once() {
        let _ports = crate::local_proxy::tests_support::gateway_ports();
        let (mut fleet, _, _) = running();
        let d = tempfile::tempdir().unwrap();
        // every port is remembered as taken by somebody else
        std::fs::create_dir_all(d.path().join("state")).unwrap();
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut ports: HashMap<String, u16> = (0..2_000u16)
            .map(|i| (format!("x{i}"), crate::local_proxy::BASE_PORT + i))
            .collect();
        ports.insert("acc_us_01".into(), taken.local_addr().unwrap().port());
        std::fs::write(
            d.path().join("state/ports.json"),
            serde_json::to_string(&ports).unwrap(),
        )
        .unwrap();
        fleet.gateway = Some((Gateway::default(), d.path().to_path_buf()));
        fleet.sync_gateway(&id("acc_us_01"));
        let gone = fleet.pump_health().unwrap();
        assert_eq!(gone, [(id("acc_us_01"), SessionState::Failover)]);
    }

    #[test]
    fn hostnames_without_resolution_are_per_account_issues_not_fatal() {
        let mut cfg = config(&accounts_active());
        cfg.resolved.remove(&id("acc_us_01"));
        let plan = FleetPlan::build(&cfg).unwrap();
        let issues = plan.issues();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].0, id("acc_us_01"));
        assert!(plan.entries[1].lane.is_none());
        assert!(
            plan.entries[2].lane.is_some(),
            "other accounts stay protected"
        );
    }

    #[test]
    fn shared_and_bypass_overlapping_lanes_are_flagged() {
        let mut cfg = config(&accounts_active());
        let same = cfg.resolved[&id("acc_us_01")];
        cfg.resolved.insert(id("acc_ca_01"), same);
        cfg.resolved
            .insert(id("acc_sg_01"), "100.64.1.2".parse().unwrap());
        let plan = FleetPlan::build(&cfg).unwrap();
        let bad: Vec<_> = plan.issues().into_iter().map(|(a, _)| a.0).collect();
        for who in ["acc_us_01", "acc_ca_01", "acc_sg_01"] {
            assert!(bad.contains(&who.to_string()), "{who} in {bad:?}");
        }
        assert!(!bad.contains(&"acc_jp_01".to_string()));
    }

    #[test]
    fn invalid_presets_or_f4_violation_are_fatal() {
        let mut cfg = config(&accounts_active());
        cfg.presets = parse_presets(&PRESETS.replace("prewarm = false", "prewarm = true")).unwrap();
        assert!(matches!(
            FleetPlan::build(&cfg),
            Err(FleetError::Profile(_))
        ));
    }

    #[test]
    fn dry_run_report_lists_every_account_and_marks_unprotected() {
        let mut cfg = config(&accounts_active());
        cfg.resolved.remove(&id("acc_us_01"));
        let text = FleetPlan::build(&cfg).unwrap().render();
        assert!(text.contains("accounts: 5"));
        assert!(text.contains("acc_uk_01") && text.contains("island"));
        assert!(text.contains("UNPROTECTED"), "{text}");
        assert!(
            text.contains(TAG_PREFIX),
            "report names the bypass rule tags"
        );
    }

    // ---------- runtime ----------

    #[test]
    fn start_installs_bypass_once_and_everyone_is_active() {
        let (fleet, fake, _c) = running();
        assert_eq!(fake.events(), vec!["bypass:4"]);
        assert!(fleet
            .status()
            .iter()
            .all(|r| r.state == SessionState::Active));
    }

    #[test]
    fn f2_throttle_never_fails_over_but_brakes_and_isolates_asn() {
        let (mut fleet, fake, _c) = running();
        let before = fleet.allowed_concurrency(&id("acc_us_01"));
        let thr = Signal::Throttle {
            retry_after: Some(Duration::from_secs(30)),
            hit_count: 1,
        };
        fleet.on_signal(&id("acc_us_01"), &thr).unwrap();
        let rows = fleet.status();
        assert_eq!(row(&rows, "acc_us_01").state, SessionState::Active);
        assert!(
            fleet.allowed_concurrency(&id("acc_us_01")) < before,
            "brake reduces concurrency"
        );
        assert!(
            fleet.allowed_concurrency(&id("acc_ca_01")) < 8,
            "brake is fleet-wide"
        );
        assert_eq!(fake.events(), vec!["bypass:4"], "no lane was killed");
    }

    #[test]
    fn netfail_fails_over_a_normal_account_and_kills_only_its_lane() {
        let (mut fleet, fake, _c) = running();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        let rows = fleet.status();
        assert_eq!(row(&rows, "acc_us_01").state, SessionState::Failover);
        assert!(row(&rows, "acc_us_01").lane_blocked);
        assert_eq!(row(&rows, "acc_ca_01").state, SessionState::Active);
        assert_eq!(fake.events(), vec!["bypass:4", "kill:acc_us_01"]);
    }

    #[test]
    fn f4_locked_account_is_quarantined_in_place_on_netfail() {
        let (mut fleet, fake, _c) = running();
        fleet.on_signal(&id("acc_uk_01"), &netfail()).unwrap();
        assert_eq!(
            row(&fleet.status(), "acc_uk_01").state,
            SessionState::Quarantined
        );
        assert!(fake.events().contains(&"kill:acc_uk_01".to_string()));
    }

    #[test]
    fn hard_challenge_quarantines_and_soft_does_not() {
        let (mut fleet, _f, _c) = running();
        fleet
            .on_signal(
                &id("acc_jp_01"),
                &Signal::SoftChallenge {
                    reason: ipplane_domain::error::SoftReason::SingleSource,
                },
            )
            .unwrap();
        assert_eq!(
            row(&fleet.status(), "acc_jp_01").state,
            SessionState::Active
        );
        fleet
            .on_signal(
                &id("acc_jp_01"),
                &Signal::HardChallenge {
                    tier_hits: 2,
                    quorum: Quorum::TwoOfThree,
                },
            )
            .unwrap();
        assert_eq!(
            row(&fleet.status(), "acc_jp_01").state,
            SessionState::Quarantined
        );
    }

    #[test]
    fn backend_failure_isolates_one_account_and_is_reported() {
        let (mut fleet, fake, _c) = running();
        fake.fail_kill.lock().unwrap().push("acc_us_01".into());
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        let rows = fleet.status();
        assert_eq!(row(&rows, "acc_us_01").state, SessionState::Failover);
        assert!(
            !row(&rows, "acc_us_01").lane_blocked,
            "the lane is still open: reported"
        );
        assert!(fleet
            .log()
            .iter()
            .any(|l| l.contains("acc_us_01") && l.contains("boom")));
        fleet.on_signal(&id("acc_ca_01"), &netfail()).unwrap();
        assert!(
            row(&fleet.status(), "acc_ca_01").lane_blocked,
            "other accounts unaffected"
        );
    }

    #[test]
    fn unknown_account_is_an_error_not_a_panic() {
        let (mut fleet, _f, _c) = running();
        assert!(matches!(
            fleet.on_signal(&id("ghost"), &netfail()),
            Err(FleetError::UnknownAccount(_))
        ));
    }

    #[test]
    fn blast_cap_pauses_the_whole_pool_and_recovery_resumes_it() {
        let (mut fleet, _f, clock) = running();
        // 5 accounts, threshold 10 %: one dead account is 20 % → pause
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        assert!(fleet.is_paused());
        assert_eq!(fleet.allowed_concurrency(&id("acc_ca_01")), 0);
        // recover: 3 stages of 3 clean checks, one every 30 s
        let mut t = 0;
        while !fleet
            .status()
            .iter()
            .all(|r| r.state == SessionState::Active)
        {
            clock.advance(30_000);
            t += 1;
            fleet
                .on_check(&id("acc_us_01"), CheckResult::Clean)
                .unwrap();
            assert!(t < 100, "recovery must finish");
        }
        assert!(!fleet.is_paused());
        assert!(fleet.allowed_concurrency(&id("acc_ca_01")) > 0);
    }

    #[test]
    fn probation_ramps_concurrency_then_releases_the_lane() {
        let (mut fleet, fake, clock) = running();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        fleet
            .on_check(&id("acc_us_01"), CheckResult::Clean)
            .unwrap();
        assert_eq!(row(&fleet.status(), "acc_us_01").probation_pct, Some(25));
        for _ in 0..40 {
            clock.advance(30_000);
            fleet
                .on_check(&id("acc_us_01"), CheckResult::Clean)
                .unwrap();
        }
        let r = fleet.status();
        assert_eq!(row(&r, "acc_us_01").state, SessionState::Active);
        assert!(!row(&r, "acc_us_01").lane_blocked);
        assert!(fake.events().contains(&"release:acc_us_01".to_string()));
    }

    #[test]
    fn failed_release_keeps_the_account_out_of_active_and_is_retried() {
        let (mut fleet, fake, clock) = running();
        fake.fail_release.lock().unwrap().push("acc_us_01".into());
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        for _ in 0..40 {
            clock.advance(30_000);
            fleet
                .on_check(&id("acc_us_01"), CheckResult::Clean)
                .unwrap();
        }
        let r = fleet.status();
        assert!(row(&r, "acc_us_01").lane_blocked, "lane still blocked");
        assert_ne!(
            row(&r, "acc_us_01").state,
            SessionState::Active,
            "never Active behind a blocked lane"
        );
        // backend recovers: the next check retries the release
        fake.fail_release.lock().unwrap().clear();
        clock.advance(30_000);
        fleet
            .on_check(&id("acc_us_01"), CheckResult::Clean)
            .unwrap();
        let r = fleet.status();
        assert_eq!(row(&r, "acc_us_01").state, SessionState::Active);
        assert!(!row(&r, "acc_us_01").lane_blocked);
    }

    #[test]
    fn dead_man_expiry_is_noticed_and_the_rules_are_re_pushed() {
        let (mut fleet, fake, _c) = running();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        assert!(!fleet.reconcile().unwrap(), "healthy: nothing to do");
        *fake.expired.lock().unwrap() = true;
        assert!(fleet.reconcile().unwrap(), "expiry detected and repaired");
        assert!(fake.events().contains(&"resync".to_string()));
        assert!(fleet.log().iter().any(|l| l.contains("dead-man")));
        assert!(!fleet.reconcile().unwrap());
    }

    #[test]
    fn group_status_counts_active_and_dead_accounts_per_group() {
        let mut cfg = config(&accounts_active());
        cfg.accounts[1].group = Some("ig".into());
        cfg.accounts[2].group = Some("ig".into());
        cfg.accounts[3].group = Some("fb".into());
        let plan = FleetPlan::build(&cfg).unwrap();
        let mut fleet = Fleet::start(
            plan,
            Fake::default(),
            Arc::new(ManualClock::new(1_000_000)),
            None,
        )
        .unwrap();
        let dead = fleet.status()[3].account.clone();
        fleet.on_signal(&dead, &netfail()).unwrap();
        let g = fleet.group_status();
        let by = |n: &str| g.iter().find(|r| r.group == n).unwrap().clone();
        assert_eq!(
            (by("ig").accounts, by("ig").active, by("ig").dead),
            (2, 2, 0)
        );
        assert_eq!(
            (by("fb").accounts, by("fb").active, by("fb").dead),
            (1, 0, 1)
        );
        assert_eq!(by("ungrouped").accounts, 2);
    }

    #[test]
    fn failed_kill_is_retried_on_the_next_reconcile() {
        let (mut fleet, fake, _c) = running();
        fake.fail_kill.lock().unwrap().push("acc_us_01".into());
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        assert!(
            !row(&fleet.status(), "acc_us_01").lane_blocked,
            "kill failed"
        );
        assert!(
            fleet.reconcile().unwrap(),
            "retry attempted (still failing)"
        );
        assert!(!row(&fleet.status(), "acc_us_01").lane_blocked);
        fake.fail_kill.lock().unwrap().clear();
        assert!(fleet.reconcile().unwrap());
        assert!(
            row(&fleet.status(), "acc_us_01").lane_blocked,
            "retry succeeded"
        );
        assert!(!fleet.reconcile().unwrap(), "nothing left to repair");
    }

    #[test]
    fn new_evidence_restarts_the_probation_ramp() {
        let (mut fleet, _f, clock) = running();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap(); // Failover
        fleet
            .on_check(&id("acc_us_01"), CheckResult::Clean)
            .unwrap();
        assert_eq!(row(&fleet.status(), "acc_us_01").probation_pct, Some(25));
        clock.advance(1_000);
        let hard = Signal::HardChallenge {
            tier_hits: 2,
            quorum: Quorum::TwoOfThree,
        };
        fleet.on_signal(&id("acc_us_01"), &hard).unwrap(); // Failover -> Quarantined
        assert_eq!(
            row(&fleet.status(), "acc_us_01").state,
            SessionState::Quarantined
        );
        assert_eq!(
            row(&fleet.status(), "acc_us_01").probation_pct,
            None,
            "ramp restarts after a worse state"
        );
    }

    #[test]
    fn account_details_expose_region_masked_endpoint_and_state() {
        let (mut fleet, _f, _c) = running();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        let d = fleet.account_details();
        let us = d.iter().find(|a| a.id.0 == "acc_us_01").unwrap();
        assert_eq!(us.region_code, "US");
        assert_eq!(us.state, SessionState::Failover);
        assert!(us.lane_blocked);
        assert!(us.ip.is_some());
        assert!(
            !us.endpoint.contains('@'),
            "no credentials: {}",
            us.endpoint
        );
        let uk = d.iter().find(|a| a.id.0 == "acc_uk_01").unwrap();
        assert_eq!(uk.region_code, "UK");
        assert!(uk.locked);
    }

    #[test]
    fn proxy_endpoint_strips_credentials() {
        assert_eq!(
            proxy_endpoint("socks5://user:p%40ss@203.0.113.5:1080/x"),
            "203.0.113.5:1080"
        );
        assert_eq!(
            proxy_endpoint("http://host.example:8080"),
            "host.example:8080"
        );
        assert_eq!(proxy_endpoint("garbage"), "?");
    }

    fn reloader_with(edit: impl Fn(&mut FleetConfig) + 'static) -> Reloader {
        Box::new(move || {
            let mut cfg = config(&accounts_active());
            edit(&mut cfg);
            FleetPlan::build(&cfg).map_err(|e| e.to_string())
        })
    }

    fn set_proxy(cfg: &mut FleetConfig, who: &str, url: &str) {
        cfg.accounts
            .iter_mut()
            .find(|a| a.id.0 == who)
            .unwrap()
            .proxy_url = url.into();
    }

    #[test]
    fn reload_moves_a_blocked_lane_for_one_account_only() {
        let (mut fleet, fake, _c) = running();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        fleet.on_signal(&id("acc_ca_01"), &netfail()).unwrap();
        let before = fake.events().len();
        fleet.set_reloader(reloader_with(|c| {
            set_proxy(c, "acc_us_01", "socks5://203.0.113.200:1080")
        }));
        let msg = fleet.reload_account(&id("acc_us_01")).unwrap();
        assert!(msg.contains("203.0.113.200:1080"), "{msg}");
        let ev = fake.events()[before..].to_vec();
        assert_eq!(
            ev,
            ["release:acc_us_01", "kill:acc_us_01"],
            "only that account touched: {ev:?}"
        );
        let r = fleet.status();
        assert!(row(&r, "acc_us_01").lane_blocked);
        assert!(
            row(&r, "acc_ca_01").lane_blocked,
            "the other dead account stays blocked"
        );
        assert_eq!(row(&r, "acc_us_01").state, SessionState::Failover);
    }

    #[test]
    fn reload_of_a_healthy_account_changes_no_rules() {
        let (mut fleet, fake, _c) = running();
        let before = fake.events().len();
        fleet.set_reloader(reloader_with(|c| {
            set_proxy(c, "acc_us_01", "socks5://203.0.113.201:1080")
        }));
        fleet.reload_account(&id("acc_us_01")).unwrap();
        assert_eq!(fake.events().len(), before);
        // a later failure now blocks the NEW lane
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        assert!(fake.events().contains(&"kill:acc_us_01".to_string()));
    }

    #[test]
    fn reload_is_refused_when_the_new_lane_is_unsafe_and_nothing_changes() {
        let (mut fleet, fake, _c) = running();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        let before = fake.events().len();
        // unresolved hostname: no lane
        fleet.set_reloader(reloader_with(|c| {
            set_proxy(c, "acc_us_01", "socks5://nowhere.example:1080");
            c.resolved.remove(&id("acc_us_01"));
        }));
        let e = fleet
            .reload_account(&id("acc_us_01"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("không có làn an toàn"), "{e}");
        // lands on a Tailscale address: refused by the rails
        fleet.set_reloader(reloader_with(|c| {
            set_proxy(c, "acc_us_01", "socks5://100.64.1.2:1080")
        }));
        assert!(fleet.reload_account(&id("acc_us_01")).is_err());
        assert_eq!(
            fake.events().len(),
            before,
            "no backend call, old block kept"
        );
        assert!(row(&fleet.status(), "acc_us_01").lane_blocked);
    }

    #[test]
    fn reload_is_refused_when_it_would_collide_with_another_account() {
        let (mut fleet, fake, _c) = running();
        let before = fake.events().len();
        // acc_ca_01 gets the lane of acc_us_01 (203.0.113.11 in `config`)
        fleet.set_reloader(reloader_with(|c| {
            set_proxy(c, "acc_ca_01", "socks5://203.0.113.11:1080")
        }));
        let cfg = config(&accounts_active());
        let us_ip = cfg.resolved[&id("acc_us_01")];
        fleet.set_reloader(reloader_with(move |c| {
            set_proxy(c, "acc_ca_01", &format!("socks5://{us_ip}:1080"))
        }));
        let e = fleet
            .reload_account(&id("acc_ca_01"))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("không có làn an toàn") || e.contains("làm xấu"),
            "{e}"
        );
        assert_eq!(fake.events().len(), before);
    }

    #[test]
    fn reload_keeps_the_old_config_when_the_old_block_cannot_be_released() {
        let (mut fleet, fake, _c) = running();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        fake.fail_release.lock().unwrap().push("acc_us_01".into());
        fleet.set_reloader(reloader_with(|c| {
            set_proxy(c, "acc_us_01", "socks5://203.0.113.200:1080")
        }));
        assert!(fleet.reload_account(&id("acc_us_01")).is_err());
        assert!(row(&fleet.status(), "acc_us_01").lane_blocked);
        let old_ip = config(&accounts_active()).resolved[&id("acc_us_01")];
        assert_eq!(fleet.plan.entries[1].lane.as_ref().unwrap().ip, old_ip);
    }

    #[test]
    fn reload_without_a_reloader_or_for_an_unknown_account_is_an_error() {
        let (mut fleet, _f, _c) = running();
        assert!(fleet.reload_account(&id("acc_us_01")).is_err());
        fleet.set_reloader(reloader_with(|_| {}));
        assert!(matches!(
            fleet.reload_account(&id("nope")),
            Err(FleetError::UnknownAccount(_))
        ));
    }

    #[test]
    fn duplicate_account_ids_are_fatal() {
        let mut cfg = config(&accounts_active());
        let dup = cfg.accounts[1].clone();
        cfg.accounts.push(dup);
        assert!(matches!(
            FleetPlan::build(&cfg),
            Err(FleetError::DuplicateAccount(_))
        ));
    }

    #[test]
    fn dirty_check_during_probation_resets_the_ramp() {
        let (mut fleet, _f, clock) = running();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        for _ in 0..4 {
            clock.advance(30_000);
            fleet
                .on_check(&id("acc_us_01"), CheckResult::Clean)
                .unwrap();
        }
        // checks 1-3 (over ≥60 s) completed stage 1; check 4 is the first of stage 2
        assert_eq!(row(&fleet.status(), "acc_us_01").probation_pct, Some(50));
        fleet
            .on_check(&id("acc_us_01"), CheckResult::Dirty)
            .unwrap();
        assert_eq!(row(&fleet.status(), "acc_us_01").probation_pct, Some(25));
    }

    #[test]
    fn shutdown_releases_lanes_in_reverse_order_then_removes_the_bypass() {
        let (mut fleet, fake, _c) = running();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        fleet.on_signal(&id("acc_ca_01"), &netfail()).unwrap();
        fleet.shutdown().unwrap();
        let ev = fake.events();
        let tail: Vec<_> = ev.iter().rev().take(3).rev().cloned().collect();
        assert_eq!(
            tail,
            vec!["release:acc_ca_01", "release:acc_us_01", "remove_all"]
        );
    }

    #[test]
    fn journal_records_kill_and_release() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fleet.wal");
        let cfg = config(&accounts_active());
        let plan = FleetPlan::build(&cfg).unwrap();
        let journal = ipplane_domain::journal::Journal::open(&path).unwrap();
        let clock = ManualClock::new(1_000_000);
        let mut fleet =
            Fleet::start(plan, Fake::default(), Arc::new(clock), Some(journal)).unwrap();
        fleet.on_signal(&id("acc_us_01"), &netfail()).unwrap();
        fleet.shutdown().unwrap();
        let kinds: Vec<_> = ipplane_domain::journal::Journal::replay(&path)
            .unwrap()
            .into_iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(
            kinds,
            vec!["fleet.start", "lane.kill", "lane.release", "fleet.shutdown"]
        );
    }

    #[test]
    fn asn_of_a_plan_entry_is_kept() {
        let plan = FleetPlan::build(&config(&accounts_active())).unwrap();
        assert_eq!(plan.entries[0].asn, Asn(5089));
    }
}

pub use pf_backend::{Guard, PfFleetBackend};
#[cfg(windows)]
pub use windows_backend::WfpFleetBackend;

/// The real Windows backend: one dynamic WFP session guarded by a dead-man watchdog. Every lane
/// kill or release swaps the whole rule set atomically, with the bypass PERMITs always present.
#[cfg(windows)]
mod windows_backend {
    use std::sync::Arc;

    use ipplane_domain::accounts_loader::AccountId;
    use ipplane_domain::clock::Clock;
    use ipplane_domain::killswitch::LaneBlock;
    use ipplane_domain::quarantine::BypassSet;
    use ipplane_platform::win::wfp::{filter_specs, fleet_specs, WfpEngine, WfpKill};

    use super::FleetBackend;

    /// [`FleetBackend`] over WFP.
    pub struct WfpFleetBackend {
        clock: Arc<dyn Clock>,
        ttl_ms: u64,
        kill: Option<WfpKill>,
        bypass: Option<BypassSet>,
        blocks: Vec<LaneBlock>,
        /// Programs under the leak guard.
        apps: Vec<String>,
    }

    impl WfpFleetBackend {
        /// Prepare a backend; nothing is installed until the fleet starts. `ttl_ms` is the
        /// dead-man lease: without [`heartbeat`](Self::heartbeat) calls every filter is removed
        /// after that long.
        ///
        /// # Errors
        /// A message if `ttl_ms` is zero.
        pub fn new(clock: Arc<dyn Clock>, ttl_ms: u64) -> Result<Self, String> {
            if ttl_ms == 0 {
                return Err("dead-man TTL must be greater than zero".into());
            }
            Ok(Self {
                clock,
                ttl_ms,
                kill: None,
                bypass: None,
                blocks: Vec::new(),
                apps: Vec::new(),
            })
        }

        /// Renew the dead-man lease; call at least every `ttl_ms / 3`.
        pub fn heartbeat(&self) {
            if let Some(k) = &self.kill {
                k.heartbeat();
            }
        }

        /// Whether the rules are still in force (false after dead-man expiry or removal).
        #[must_use]
        pub fn is_armed(&self) -> bool {
            self.kill.as_ref().is_some_and(WfpKill::is_armed)
        }

        fn push(&self) -> Result<(), String> {
            let (Some(kill), Some(bypass)) = (&self.kill, &self.bypass) else {
                return Err("bypass is not installed".into());
            };
            kill.update(&fleet_specs(bypass, &self.apps, &self.blocks))
                .map_err(|e| e.to_string())
        }
    }

    impl FleetBackend for WfpFleetBackend {
        fn install_bypass(&mut self, bypass: &BypassSet) -> Result<(), String> {
            let engine = WfpEngine::open_dynamic().map_err(|e| e.to_string())?;
            let kill = WfpKill::arm(
                engine,
                &filter_specs(bypass),
                self.ttl_ms,
                self.clock.clone(),
            )
            .map_err(|e| e.to_string())?;
            self.kill = Some(kill);
            self.bypass = Some(bypass.clone());
            Ok(())
        }

        fn guard_apps(&mut self, apps: &[String]) -> Result<(), String> {
            let before = std::mem::replace(&mut self.apps, apps.to_vec());
            self.push().inspect_err(|_| self.apps = before)
        }

        fn armed(&self) -> bool {
            self.is_armed()
        }

        fn resync(&mut self) -> Result<(), String> {
            self.push()
        }

        fn update_lanes(&mut self, add: &[LaneBlock], remove: &[AccountId]) -> Result<(), String> {
            let before = self.blocks.clone();
            self.blocks.retain(|b| {
                !remove.contains(&b.account) && !add.iter().any(|a| a.account == b.account)
            });
            self.blocks.extend_from_slice(add);
            self.push().inspect_err(|_| self.blocks = before)
        }

        fn kill_lane(&mut self, block: &LaneBlock) -> Result<(), String> {
            self.update_lanes(std::slice::from_ref(block), &[])
        }

        fn release_lane(&mut self, account: &AccountId) -> Result<(), String> {
            self.update_lanes(&[], std::slice::from_ref(account))
        }

        fn remove_all(&mut self) -> Result<(), String> {
            self.blocks.clear();
            match &self.kill {
                Some(k) => k.disarm().map(|_| ()).map_err(|e| e.to_string()),
                None => Ok(()),
            }
        }
    }
}

/// macOS backend: the same rule model as WFP rendered into a `pf` anchor. pf rules survive a
/// crashed process, so a separate watchdog process (the [`Guard`]) flushes the anchor when the
/// heartbeat stops or this process disappears. Compiled on every OS so it is tested everywhere; only [`PfFleetBackend::system`] touches the machine.
mod pf_backend {
    use ipplane_domain::accounts_loader::AccountId;
    use ipplane_domain::killswitch::{KillPlan, LaneBlock};
    use ipplane_domain::quarantine::BypassSet;
    use ipplane_platform::pf::{PfEngine, Runner, SysRunner, ANCHOR};
    use ipplane_platform::win::wfp::{filter_specs, kill_specs};
    use parking_lot::Mutex;

    use super::FleetBackend;

    /// Handle to the dead-man watchdog.
    pub trait Guard: Send {
        /// Renew the lease.
        fn beat(&mut self);
        /// Whether the watchdog is still running (false once it has flushed the rules).
        fn alive(&mut self) -> bool;
    }

    type Spawn = Box<dyn Fn(u64) -> Result<Box<dyn Guard>, String> + Send + Sync>;

    /// [`FleetBackend`] over pf.
    pub struct PfFleetBackend<R: Runner> {
        engine: PfEngine<R>,
        ttl_ms: u64,
        spawn: Spawn,
        guard: Mutex<Option<Box<dyn Guard>>>,
        bypass: Option<BypassSet>,
        blocks: Vec<LaneBlock>,
    }

    impl<R: Runner> PfFleetBackend<R> {
        /// Backend over `engine`; `spawn` starts a watchdog with the given TTL.
        ///
        /// # Errors
        /// A message if `ttl_ms` is zero.
        pub fn new(
            engine: PfEngine<R>,
            ttl_ms: u64,
            spawn: impl Fn(u64) -> Result<Box<dyn Guard>, String> + Send + Sync + 'static,
        ) -> Result<Self, String> {
            if ttl_ms == 0 {
                return Err("dead-man TTL must be greater than zero".into());
            }
            Ok(Self {
                engine,
                ttl_ms,
                spawn: Box::new(spawn),
                guard: Mutex::new(None),
                bypass: None,
                blocks: Vec::new(),
            })
        }

        /// Renew the dead-man lease; call at least every `ttl_ms / 3`.
        pub fn heartbeat(&self) {
            if let Some(g) = self.guard.lock().as_mut() {
                g.beat();
            }
        }

        fn push(&self) -> Result<(), String> {
            let Some(bypass) = &self.bypass else {
                return Err("bypass is not installed".into());
            };
            let specs = if self.blocks.is_empty() {
                filter_specs(bypass)
            } else {
                kill_specs(
                    bypass,
                    &KillPlan {
                        blocks: self.blocks.clone(),
                        ttl_ms: self.ttl_ms,
                    },
                )
            };
            self.engine
                .replace(&specs)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }

        fn start_guard(&self) -> Result<(), String> {
            *self.guard.lock() = Some((self.spawn)(self.ttl_ms)?);
            Ok(())
        }
    }

    impl PfFleetBackend<SysRunner> {
        /// Real pf (needs root) with this executable's `pf-watchdog` subcommand as the guard.
        ///
        /// # Errors
        /// A message if `ttl_ms` is zero.
        pub fn system(ttl_ms: u64) -> Result<Self, String> {
            Self::new(PfEngine::new(SysRunner, ANCHOR), ttl_ms, spawn_system_guard)
        }
    }

    struct ChildGuard {
        child: std::process::Child,
        stdin: std::process::ChildStdin,
    }

    impl Guard for ChildGuard {
        fn beat(&mut self) {
            use std::io::Write;
            let _ = self
                .stdin
                .write_all(b"\n")
                .and_then(|()| self.stdin.flush());
        }
        fn alive(&mut self) -> bool {
            matches!(self.child.try_wait(), Ok(None))
        }
    }

    fn spawn_system_guard(ttl_ms: u64) -> Result<Box<dyn Guard>, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut child = std::process::Command::new(exe)
            .args([
                "pf-watchdog",
                "--ttl-ms",
                &ttl_ms.to_string(),
                "--anchor",
                ANCHOR,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start the pf watchdog: {e}"))?;
        let stdin = child.stdin.take().ok_or("watchdog stdin unavailable")?;
        Ok(Box::new(ChildGuard { child, stdin }))
    }

    impl<R: Runner> FleetBackend for PfFleetBackend<R> {
        fn install_bypass(&mut self, bypass: &BypassSet) -> Result<(), String> {
            self.engine
                .install(&filter_specs(bypass))
                .map_err(|e| e.to_string())?;
            self.bypass = Some(bypass.clone());
            if let Err(e) = self.start_guard() {
                // Never leave rules without a watchdog.
                let _ = self.engine.remove_all();
                return Err(e);
            }
            Ok(())
        }

        fn armed(&self) -> bool {
            self.guard.lock().as_mut().is_some_and(|g| g.alive())
        }

        fn resync(&mut self) -> Result<(), String> {
            self.start_guard()?;
            self.push()
        }

        fn update_lanes(&mut self, add: &[LaneBlock], remove: &[AccountId]) -> Result<(), String> {
            let before = self.blocks.clone();
            self.blocks.retain(|b| {
                !remove.contains(&b.account) && !add.iter().any(|a| a.account == b.account)
            });
            self.blocks.extend_from_slice(add);
            self.push().inspect_err(|_| self.blocks = before)
        }

        fn kill_lane(&mut self, block: &LaneBlock) -> Result<(), String> {
            self.update_lanes(std::slice::from_ref(block), &[])
        }

        fn release_lane(&mut self, account: &AccountId) -> Result<(), String> {
            self.update_lanes(&[], std::slice::from_ref(account))
        }

        fn remove_all(&mut self) -> Result<(), String> {
            self.blocks.clear();
            self.engine
                .remove_all()
                .map(|_| ())
                .map_err(|e| e.to_string())?;
            *self.guard.lock() = None; // closing its stdin lets the watchdog exit
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use ipplane_platform::pf::PfError;
        use std::sync::Arc;

        #[derive(Clone, Default)]
        struct FakePf {
            loads: Arc<Mutex<Vec<String>>>,
            flushed: Arc<Mutex<u32>>,
            fail_load: Arc<Mutex<bool>>,
        }

        impl Runner for FakePf {
            fn pfctl(&self, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
                match args {
                    ["-E"] => Ok("Token : 7\n".into()),
                    ["-a", _, "-f", "-"] => {
                        if *self.fail_load.lock() {
                            return Err("load failed".into());
                        }
                        self.loads.lock().push(stdin.unwrap_or("").to_owned());
                        Ok(String::new())
                    }
                    ["-a", _, "-F", "all"] => {
                        *self.flushed.lock() += 1;
                        Ok(String::new())
                    }
                    _ => Ok(String::new()),
                }
            }
        }

        #[derive(Clone, Default)]
        struct GuardState {
            beats: Arc<Mutex<u32>>,
            alive: Arc<Mutex<bool>>,
            spawned: Arc<Mutex<u32>>,
        }

        struct FakeGuard(GuardState);
        impl Guard for FakeGuard {
            fn beat(&mut self) {
                *self.0.beats.lock() += 1;
            }
            fn alive(&mut self) -> bool {
                *self.0.alive.lock()
            }
        }

        fn bypass() -> BypassSet {
            BypassSet::from_policy(
                &["100.64.0.0/10".into(), "192.168.0.0/16".into()],
                &[9000],
                &[1935],
            )
            .unwrap()
        }

        fn block(id: &str, ip: &str) -> LaneBlock {
            LaneBlock {
                account: AccountId(id.into()),
                ip: ip.parse().unwrap(),
                port: 1080,
                weight: 4,
                locked: false,
            }
        }

        fn backend() -> (PfFleetBackend<FakePf>, FakePf, GuardState) {
            let pf = FakePf::default();
            let gs = GuardState::default();
            let g2 = gs.clone();
            let b = PfFleetBackend::new(PfEngine::new(pf.clone(), "a"), 3_000, move |_| {
                *g2.alive.lock() = true;
                *g2.spawned.lock() += 1;
                Ok(Box::new(FakeGuard(g2.clone())) as Box<dyn Guard>)
            })
            .unwrap();
            (b, pf, gs)
        }

        #[test]
        fn lifecycle_installs_bypass_then_swaps_lane_blocks_and_cleans_up() {
            let (mut b, pf, gs) = backend();
            b.install_bypass(&bypass()).unwrap();
            assert!(b.armed());
            assert!(!pf.loads.lock()[0].contains("block"));
            b.kill_lane(&block("a", "203.0.113.5")).unwrap();
            b.kill_lane(&block("b", "203.0.113.6")).unwrap();
            let last = pf.loads.lock().last().unwrap().clone();
            assert!(
                last.contains("203.0.113.5 port 1080") && last.contains("203.0.113.6 port 1080")
            );
            b.release_lane(&AccountId("a".into())).unwrap();
            let last = pf.loads.lock().last().unwrap().clone();
            assert!(!last.contains("203.0.113.5") && last.contains("203.0.113.6"));
            b.heartbeat();
            assert_eq!(*gs.beats.lock(), 1);
            b.remove_all().unwrap();
            assert_eq!(*pf.flushed.lock(), 1);
            assert!(!b.armed(), "no guard after cleanup");
        }

        #[test]
        fn a_batch_is_one_load_and_a_failed_one_changes_nothing() {
            let (mut b, pf, _g) = backend();
            b.install_bypass(&bypass()).unwrap();
            let before = pf.loads.lock().len();
            let (x, y) = (block("a", "203.0.113.5"), block("b", "203.0.113.6"));
            b.update_lanes(&[x, y], &[]).unwrap();
            assert_eq!(pf.loads.lock().len(), before + 1);
            *pf.fail_load.lock() = true;
            let z = block("c", "203.0.113.7");
            assert!(b.update_lanes(&[z], &[AccountId("a".into())]).is_err());
            *pf.fail_load.lock() = false;
            b.resync().unwrap();
            let last = pf.loads.lock().last().unwrap().clone();
            assert!(last.contains("203.0.113.5") && last.contains("203.0.113.6"));
            assert!(!last.contains("203.0.113.7"));
        }

        #[test]
        fn failed_kill_is_rolled_back_so_a_retry_starts_clean() {
            let (mut b, pf, _g) = backend();
            b.install_bypass(&bypass()).unwrap();
            *pf.fail_load.lock() = true;
            assert!(b.kill_lane(&block("a", "203.0.113.5")).is_err());
            *pf.fail_load.lock() = false;
            b.release_lane(&AccountId("a".into())).unwrap();
            assert!(!pf.loads.lock().last().unwrap().contains("203.0.113.5"));
        }

        #[test]
        fn dead_watchdog_is_noticed_and_resync_restarts_it_and_reloads_current_blocks() {
            let (mut b, pf, gs) = backend();
            b.install_bypass(&bypass()).unwrap();
            b.kill_lane(&block("a", "203.0.113.5")).unwrap();
            *gs.alive.lock() = false; // watchdog flushed the rules and exited
            assert!(!b.armed());
            b.resync().unwrap();
            assert!(b.armed());
            assert_eq!(*gs.spawned.lock(), 2);
            assert!(pf
                .loads
                .lock()
                .last()
                .unwrap()
                .contains("203.0.113.5 port 1080"));
        }

        #[test]
        fn no_watchdog_means_no_rules_left_behind() {
            let pf = FakePf::default();
            let mut b = PfFleetBackend::new(PfEngine::new(pf.clone(), "a"), 3_000, |_| {
                Err("cannot spawn".into())
            })
            .unwrap();
            assert!(b.install_bypass(&bypass()).is_err());
            assert_eq!(*pf.flushed.lock(), 1, "rules were flushed again");
        }

        #[test]
        fn zero_ttl_is_refused() {
            let e = PfEngine::new(FakePf::default(), "a");
            assert!(PfFleetBackend::new(e, 0, |_| Err("x".into())).is_err());
            let _ = PfError::Render(String::new());
        }
    }
}
