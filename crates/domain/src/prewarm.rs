//! #12 predictive pre-warm: start an account's standby path shortly before expected activity.
//!
//! F4: a `locked_region` account is never pre-warmed. Pre-warm also backs off under throttling
//! (canary brake), skips isolated ASNs, and never exceeds a concurrency cap.
use std::collections::{HashMap, HashSet};

use crate::accounts_loader::{Account, AccountId};
use crate::asn_cache::AsnIsolator;

/// Below this canary brake, pre-warm backs off entirely (the fleet is being throttled).
pub const MIN_BRAKE_FOR_PREWARM: f64 = 0.5;

/// When an account is expected to become active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityWindow {
    pub account: AccountId,
    pub start_ms: u64,
}

/// Pre-warm tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrewarmConfig {
    /// How long before `start_ms` warming begins.
    pub lead_ms: u64,
    /// Most accounts warming at the same moment.
    pub max_concurrent: usize,
}

/// Start warming `account` at `warm_at_ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrewarmAction {
    pub account: AccountId,
    pub warm_at_ms: u64,
}

/// Why a window produced no action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrewarmSkip {
    /// F4: `locked_region` accounts are never pre-warmed.
    Locked,
    ProfileDisabled,
    AsnIsolated,
    Braked,
    OverCap,
    Past,
    Duplicate,
    UnknownAccount,
}

/// Result of planning: actions in warm order, skips in window order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrewarmPlan {
    pub actions: Vec<PrewarmAction>,
    pub skipped: Vec<(AccountId, PrewarmSkip)>,
}

/// Plan pre-warm actions. `enabled` holds the accounts whose profile allows pre-warm.
#[must_use]
pub fn plan_prewarm(
    now_ms: u64,
    windows: &[ActivityWindow],
    accounts: &[Account],
    enabled: &HashSet<AccountId>,
    isolator: &AsnIsolator,
    brake: f64,
    cfg: &PrewarmConfig,
) -> PrewarmPlan {
    let by_id: HashMap<&AccountId, &Account> = accounts.iter().map(|a| (&a.id, a)).collect();
    let mut earliest: HashMap<&AccountId, u64> = HashMap::new();
    for w in windows {
        let e = earliest.entry(&w.account).or_insert(w.start_ms);
        *e = (*e).min(w.start_ms);
    }
    let mut plan = PrewarmPlan::default();
    let mut seen: HashSet<&AccountId> = HashSet::new();
    // (warm_at, start, account) of windows that passed every per-account check.
    let mut candidates: Vec<(u64, u64, AccountId)> = Vec::new();
    for w in windows {
        let skip = |plan: &mut PrewarmPlan, why| plan.skipped.push((w.account.clone(), why));
        if w.start_ms != earliest[&w.account] || !seen.insert(&w.account) {
            skip(&mut plan, PrewarmSkip::Duplicate);
            continue;
        }
        let Some(acc) = by_id.get(&w.account) else {
            skip(&mut plan, PrewarmSkip::UnknownAccount);
            continue;
        };
        if acc.locked_region {
            skip(&mut plan, PrewarmSkip::Locked);
        } else if !enabled.contains(&w.account) {
            skip(&mut plan, PrewarmSkip::ProfileDisabled);
        } else if w.start_ms <= now_ms {
            skip(&mut plan, PrewarmSkip::Past);
        } else if isolator.is_isolated(acc.asn, now_ms) {
            skip(&mut plan, PrewarmSkip::AsnIsolated);
        } else if brake < MIN_BRAKE_FOR_PREWARM {
            skip(&mut plan, PrewarmSkip::Braked);
        } else {
            let warm_at = w.start_ms.saturating_sub(cfg.lead_ms).max(now_ms);
            candidates.push((warm_at, w.start_ms, w.account.clone()));
        }
    }
    candidates.sort_by(|a, b| (a.0, a.1, &a.2 .0).cmp(&(b.0, b.1, &b.2 .0)));
    let mut accepted: Vec<(u64, u64)> = Vec::new();
    let in_flight = |accepted: &[(u64, u64)], t: u64| {
        accepted.iter().filter(|(w, s)| *w <= t && t < *s).count()
    };
    for (warm_at, start, account) in candidates {
        let mut points = vec![warm_at];
        points.extend(
            accepted
                .iter()
                .map(|(w, _)| *w)
                .filter(|w| *w > warm_at && *w < start),
        );
        if points
            .iter()
            .any(|t| in_flight(&accepted, *t) + 1 > cfg.max_concurrent)
        {
            plan.skipped.push((account, PrewarmSkip::OverCap));
        } else {
            accepted.push((warm_at, start));
            plan.actions.push(PrewarmAction {
                account,
                warm_at_ms: warm_at,
            });
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts_loader::{Account, AccountId, Asn, Region};
    use crate::asn_cache::AsnIsolator;
    use std::collections::HashSet;

    fn acc(id: &str, asn: u32, locked: bool) -> Account {
        Account {
            id: AccountId(id.into()),
            region: Region::Us,
            locked_region: locked,
            asn: Asn(asn),
            proxy_url: "socks5://203.0.113.1:1080".into(),
            note: None,
            group: None,
            resolved_ip: None,
            pool: None,
            sample: false,
            exclude: false,
        }
    }

    fn win(id: &str, start_ms: u64) -> ActivityWindow {
        ActivityWindow {
            account: AccountId(id.into()),
            start_ms,
        }
    }

    fn enabled(ids: &[&str]) -> HashSet<AccountId> {
        ids.iter().map(|i| AccountId((*i).into())).collect()
    }

    fn cfg() -> PrewarmConfig {
        PrewarmConfig {
            lead_ms: 60_000,
            max_concurrent: 2,
        }
    }

    fn plan(
        accs: &[Account],
        wins: &[ActivityWindow],
        on: &[&str],
        brake: f64,
        iso: &AsnIsolator,
    ) -> PrewarmPlan {
        plan_prewarm(1_000_000, wins, accs, &enabled(on), iso, brake, &cfg())
    }

    #[test]
    fn warms_lead_time_before_start() {
        let p = plan(
            &[acc("a", 1, false)],
            &[win("a", 1_300_000)],
            &["a"],
            1.0,
            &AsnIsolator::new(3, 60_000),
        );
        assert_eq!(
            p.actions,
            vec![PrewarmAction {
                account: AccountId("a".into()),
                warm_at_ms: 1_240_000
            }]
        );
        assert!(p.skipped.is_empty());
    }

    #[test]
    fn warm_time_is_clamped_to_now_and_past_starts_are_skipped() {
        let iso = AsnIsolator::new(3, 60_000);
        let p = plan(
            &[acc("a", 1, false), acc("b", 2, false)],
            &[win("a", 1_030_000), win("b", 900_000)],
            &["a", "b"],
            1.0,
            &iso,
        );
        assert_eq!(
            p.actions[0].warm_at_ms, 1_000_000,
            "inside the lead window: warm now"
        );
        assert_eq!(p.skipped, vec![(AccountId("b".into()), PrewarmSkip::Past)]);
    }

    #[test]
    fn f4_locked_account_is_never_prewarmed() {
        let p = plan(
            &[acc("uk", 1, true)],
            &[win("uk", 1_300_000)],
            &["uk"],
            1.0,
            &AsnIsolator::new(3, 60_000),
        );
        assert!(p.actions.is_empty());
        assert_eq!(
            p.skipped,
            vec![(AccountId("uk".into()), PrewarmSkip::Locked)]
        );
    }

    #[test]
    fn profile_disabled_isolated_and_braked_are_skipped() {
        let mut iso = AsnIsolator::new(1, 600_000);
        iso.record_throttle(Asn(7), 999_000);
        let accs = [
            acc("off", 1, false),
            acc("iso", 7, false),
            acc("ok", 2, false),
        ];
        let wins = [
            win("off", 1_300_000),
            win("iso", 1_300_000),
            win("ok", 1_300_000),
        ];
        let p = plan(&accs, &wins, &["iso", "ok"], 1.0, &iso);
        assert_eq!(p.actions.len(), 1);
        assert!(p
            .skipped
            .contains(&(AccountId("off".into()), PrewarmSkip::ProfileDisabled)));
        assert!(p
            .skipped
            .contains(&(AccountId("iso".into()), PrewarmSkip::AsnIsolated)));
        let braked = plan(
            &accs[2..],
            &wins[2..],
            &["ok"],
            0.3,
            &AsnIsolator::new(3, 60_000),
        );
        assert_eq!(
            braked.skipped,
            vec![(AccountId("ok".into()), PrewarmSkip::Braked)]
        );
        let mild = plan(
            &accs[2..],
            &wins[2..],
            &["ok"],
            0.7,
            &AsnIsolator::new(3, 60_000),
        );
        assert_eq!(mild.actions.len(), 1);
    }

    #[test]
    fn concurrency_cap_is_enforced_deterministically() {
        let accs = [acc("a", 1, false), acc("b", 2, false), acc("c", 3, false)];
        let wins = [
            win("c", 1_300_000),
            win("a", 1_300_000),
            win("b", 1_300_000),
        ];
        let p = plan(
            &accs,
            &wins,
            &["a", "b", "c"],
            1.0,
            &AsnIsolator::new(3, 60_000),
        );
        let names: Vec<_> = p.actions.iter().map(|a| a.account.0.as_str()).collect();
        assert_eq!(names, vec!["a", "b"], "ties broken by account id");
        assert_eq!(
            p.skipped,
            vec![(AccountId("c".into()), PrewarmSkip::OverCap)]
        );
    }

    #[test]
    fn non_overlapping_windows_all_fit_under_the_cap() {
        let accs = [acc("a", 1, false), acc("b", 2, false), acc("c", 3, false)];
        let wins = [
            win("a", 1_100_000),
            win("b", 1_400_000),
            win("c", 1_700_000),
        ];
        let p = plan(
            &accs,
            &wins,
            &["a", "b", "c"],
            1.0,
            &AsnIsolator::new(3, 60_000),
        );
        assert_eq!(p.actions.len(), 3);
    }

    #[test]
    fn duplicate_windows_keep_the_earliest() {
        let p = plan(
            &[acc("a", 1, false)],
            &[win("a", 1_500_000), win("a", 1_300_000)],
            &["a"],
            1.0,
            &AsnIsolator::new(3, 60_000),
        );
        assert_eq!(p.actions.len(), 1);
        assert_eq!(p.actions[0].warm_at_ms, 1_240_000);
        assert_eq!(
            p.skipped,
            vec![(AccountId("a".into()), PrewarmSkip::Duplicate)]
        );
    }

    #[test]
    fn unknown_account_window_is_skipped() {
        let p = plan(
            &[],
            &[win("ghost", 1_300_000)],
            &["ghost"],
            1.0,
            &AsnIsolator::new(3, 60_000),
        );
        assert_eq!(
            p.skipped,
            vec![(AccountId("ghost".into()), PrewarmSkip::UnknownAccount)]
        );
    }
}
