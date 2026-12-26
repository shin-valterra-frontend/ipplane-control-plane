//! From raw connection results to signals the state machine may act on. Isolating an account is
//! cheap to do and slow to undo (probation), so one failed connection is not enough, and an
//! outage of this machine's own network must not take the whole fleet down.

use std::collections::HashMap;

use crate::accounts_loader::AccountId;
use crate::error::Signal;

/// Failures in a row, without a success, before an account counts as down.
const MIN_FAILS: u32 = 3;
/// ... and the time they must span, so that one bad moment or one check is not enough.
const MIN_SPAN_MS: u64 = 20_000;
/// A failure this long after the previous one starts a new row.
const STALE_MS: u64 = 180_000;
/// A throttled connection also looks like a failed one to whoever made it. F2: for this long
/// after a 429 no failure counts, and further 429s are the same event.
const THROTTLE_MS: u64 = 15_000;

/// What to do with one result.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// Not enough to act on.
    Wait,
    /// Hand this to the state machine.
    Act(Signal),
    /// The account looks down, but so does everything else: probably this machine's network.
    UplinkSuspect,
}

#[derive(Debug, Clone, Copy, Default)]
struct Row {
    fails: u32,
    first_fail: u64,
    last_fail: Option<u64>,
    last_ok: Option<u64>,
    /// Last 429 seen, and last one handed on.
    last_throttle: Option<u64>,
    told_throttle: Option<u64>,
}

fn within(at: Option<u64>, now: u64, ms: u64) -> bool {
    at.is_some_and(|t| now.saturating_sub(t) < ms)
}

/// Evidence per account.
#[derive(Debug, Default)]
pub struct HealthGate {
    rows: HashMap<AccountId, Row>,
}

impl HealthGate {
    /// Record one result for `who`. `peers` are the other accounts in service.
    pub fn observe(
        &mut self,
        who: &AccountId,
        signal: &Signal,
        now: u64,
        peers: &[AccountId],
    ) -> Verdict {
        match signal {
            Signal::Healthy => {
                self.recovered(who, now);
                Verdict::Wait
            }
            Signal::Throttle { .. } => {
                let row = self.rows.entry(who.clone()).or_default();
                row.fails = 0;
                row.last_throttle = Some(now);
                if within(row.told_throttle, now, THROTTLE_MS) {
                    return Verdict::Wait;
                }
                row.told_throttle = Some(now);
                Verdict::Act(signal.clone())
            }
            Signal::NetFail { .. } => self.failed(who, signal, now, peers),
            _ => Verdict::Act(signal.clone()),
        }
    }

    fn recovered(&mut self, who: &AccountId, now: u64) {
        let row = self.rows.entry(who.clone()).or_default();
        let (fails, since) = (row.fails, row.first_fail);
        row.fails = 0;
        row.last_ok = Some(now);
        // An account coming back from a real outage: whoever failed alongside it gets a fresh
        // start, or the slowest one to recover would be isolated for the shared outage.
        if fails >= 2 {
            for r in self.rows.values_mut() {
                if r.last_fail.is_some_and(|t| t >= since) {
                    r.fails = 0;
                }
            }
        }
    }

    fn failed(
        &mut self,
        who: &AccountId,
        signal: &Signal,
        now: u64,
        peers: &[AccountId],
    ) -> Verdict {
        let row = self.rows.entry(who.clone()).or_default();
        if within(row.last_throttle, now, THROTTLE_MS) {
            return Verdict::Wait;
        }
        if row.fails == 0 || !within(row.last_fail, now, STALE_MS) {
            row.fails = 0;
            row.first_fail = now;
        }
        row.fails += 1;
        row.last_fail = Some(now);
        let since = row.first_fail;
        if row.fails < MIN_FAILS || now.saturating_sub(since) < MIN_SPAN_MS {
            return Verdict::Wait;
        }
        row.fails = 0;
        let seen = |at: fn(&Row) -> Option<u64>| {
            peers
                .iter()
                .filter_map(|p| self.rows.get(p).and_then(at))
                .any(|t| t >= since)
        };
        if seen(|r| r.last_fail) && !seen(|r| r.last_ok) {
            return Verdict::UplinkSuspect;
        }
        Verdict::Act(signal.clone())
    }

    /// Forget an account (its proxy changed, or it left service).
    pub fn forget(&mut self, who: &AccountId) {
        self.rows.remove(who);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::NetFailKind;

    fn id(s: &str) -> AccountId {
        AccountId(s.into())
    }
    fn fail() -> Signal {
        Signal::NetFail {
            kind: NetFailKind::Timeout,
        }
    }
    fn throttle() -> Signal {
        Signal::Throttle {
            retry_after: None,
            hit_count: 1,
        }
    }
    /// Verdicts for `a` alone, one per `(time in s, signal)`.
    fn alone(steps: &[(u64, Signal)]) -> Vec<Verdict> {
        let mut g = HealthGate::default();
        steps
            .iter()
            .map(|(t, s)| g.observe(&id("a"), s, t * 1_000, &[]))
            .collect()
    }

    #[test]
    fn three_failures_over_twenty_seconds_are_a_failure() {
        assert_eq!(
            alone(&[(0, fail()), (1, fail()), (30, fail())]),
            [Verdict::Wait, Verdict::Wait, Verdict::Act(fail())]
        );
    }

    #[test]
    fn a_burst_or_a_success_in_between_or_old_failures_are_not() {
        let quiet = |steps: &[(u64, Signal)]| {
            let v = alone(steps);
            assert!(v.iter().all(|v| *v == Verdict::Wait), "{v:?}");
        };
        quiet(&[(0, fail()), (1, fail()), (2, fail()), (3, fail())]);
        quiet(&[
            (0, fail()),
            (15, fail()),
            (20, Signal::Healthy),
            (30, fail()),
        ]);
        quiet(&[(0, fail()), (30, fail()), (300, fail()), (301, fail())]);
    }

    #[test]
    fn a_throttle_passes_once_and_never_turns_into_a_failure() {
        let v = alone(&[
            (0, throttle()),
            (1, throttle()),
            (2, fail()),
            (30, throttle()),
            (31, fail()),
            (60, throttle()),
            (61, fail()),
            (90, throttle()),
            (91, fail()),
        ]);
        assert_eq!(v[0], Verdict::Act(throttle()));
        assert_eq!(v[1], Verdict::Wait, "the same event");
        assert_eq!(v[3], Verdict::Act(throttle()));
        assert!(!v.contains(&Verdict::Act(fail())), "F2: {v:?}");
    }

    #[test]
    fn when_every_account_fails_at_once_the_machine_is_suspected_not_the_proxies() {
        let (a, b) = (id("a"), id("b"));
        let mut g = HealthGate::default();
        for t in [0, 30_000, 60_000, 90_000, 120_000] {
            for (who, peer) in [(&a, &b), (&b, &a)] {
                let v = g.observe(who, &fail(), t, std::slice::from_ref(peer));
                assert!(!matches!(v, Verdict::Act(_)), "{t}: {v:?}");
            }
        }
        // the network is back: b works, and a late failure of a is not yet proof against a
        g.observe(&b, &Signal::Healthy, 121_000, std::slice::from_ref(&a));
        let v = g.observe(&a, &fail(), 122_000, std::slice::from_ref(&b));
        assert_eq!(v, Verdict::Wait);
    }

    #[test]
    fn an_account_that_fails_while_another_works_is_isolated() {
        let (a, b) = (id("a"), id("b"));
        let mut g = HealthGate::default();
        let mut last = Verdict::Wait;
        for t in [0, 30_000, 60_000] {
            g.observe(&b, &Signal::Healthy, t + 1, std::slice::from_ref(&a));
            last = g.observe(&a, &fail(), t + 2, std::slice::from_ref(&b));
        }
        assert_eq!(last, Verdict::Act(fail()));
    }

    #[test]
    fn a_silent_peer_says_nothing_about_the_machine() {
        let mut g = HealthGate::default();
        let peers = [id("b")];
        g.observe(&id("a"), &fail(), 0, &peers);
        g.observe(&id("a"), &fail(), 1, &peers);
        assert_eq!(
            g.observe(&id("a"), &fail(), 30_000, &peers),
            Verdict::Act(fail())
        );
    }

    #[test]
    fn challenges_pass_untouched_and_forgetting_starts_over() {
        let soft = Signal::SoftChallenge {
            reason: crate::error::SoftReason::SingleSource,
        };
        assert_eq!(alone(&[(0, soft.clone())]), [Verdict::Act(soft)]);
        let mut g = HealthGate::default();
        g.observe(&id("a"), &fail(), 0, &[]);
        g.observe(&id("a"), &fail(), 1, &[]);
        g.forget(&id("a"));
        assert_eq!(g.observe(&id("a"), &fail(), 30_000, &[]), Verdict::Wait);
    }
}
