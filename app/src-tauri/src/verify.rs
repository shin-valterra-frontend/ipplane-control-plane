//! Proof that traffic passes through each account's proxy: the only thing that may turn the
//! light green. Results expire, belong to one proxy endpoint, and are dropped with the engine.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Checks running at the same time.
pub const PARALLEL: usize = 16;
/// Longest wait for one step of a check.
pub const TIMEOUT: Duration = Duration::from_secs(6);
/// A success older than this proves nothing any more.
const FRESH: Duration = Duration::from_secs(150);

/// One account to check through its local gateway port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub id: String,
    /// Proxy endpoint: after a proxy change the old result no longer counts.
    pub endpoint: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// Not checked yet, or the last result is too old.
    Unknown,
    Passed,
    Failed,
}

#[derive(Default)]
pub struct Checks {
    epoch: u64,
    done: HashMap<(String, String), (bool, Instant)>,
}

/// Small fleets are checked every 30 s; larger ones every 60 s, because every check is paid
/// proxy traffic (about 1 KB).
fn interval(accounts: usize) -> Duration {
    Duration::from_secs(if accounts <= 10 { 30 } else { 60 })
}

impl Checks {
    /// Forget everything that was measured for another engine.
    fn enter(&mut self, epoch: u64) {
        if self.epoch != epoch {
            self.epoch = epoch;
            self.done.clear();
        }
    }

    /// Accounts to check now, longest-waiting first.
    pub fn due(&mut self, epoch: u64, targets: &[Target], now: Instant) -> Vec<Target> {
        self.enter(epoch);
        let every = interval(targets.len());
        let last = |t: &Target| {
            self.done
                .get(&(t.id.clone(), t.endpoint.clone()))
                .map(|d| d.1)
        };
        let mut v: Vec<Target> = targets
            .iter()
            .filter(|t| last(t).is_none_or(|at| now.saturating_duration_since(at) >= every))
            .cloned()
            .collect();
        v.sort_by_key(last);
        v
    }

    /// Store a result measured while `epoch` was current; ignored if the engine changed since.
    pub fn record(&mut self, epoch: u64, t: &Target, ok: bool, now: Instant) {
        if self.epoch == epoch {
            self.done
                .insert((t.id.clone(), t.endpoint.clone()), (ok, now));
        }
    }

    pub fn proof(&self, epoch: u64, id: &str, endpoint: &str, now: Instant) -> Proof {
        if self.epoch != epoch {
            return Proof::Unknown;
        }
        match self.done.get(&(id.to_owned(), endpoint.to_owned())) {
            Some((_, at)) if now.saturating_duration_since(*at) >= FRESH => Proof::Unknown,
            Some((true, _)) => Proof::Passed,
            Some((false, _)) => Proof::Failed,
            None => Proof::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(id: &str) -> Target {
        Target {
            id: id.into(),
            endpoint: "203.0.113.1:1080".into(),
            port: 17_080,
        }
    }

    const EP: &str = "203.0.113.1:1080";

    #[test]
    fn nothing_is_proven_until_a_check_passed_and_a_failure_replaces_it() {
        let (mut c, now) = (Checks::default(), Instant::now());
        assert_eq!(c.due(1, &[t("a")], now), [t("a")]);
        assert_eq!(c.proof(1, "a", EP, now), Proof::Unknown);
        c.record(1, &t("a"), true, now);
        assert_eq!(c.proof(1, "a", EP, now), Proof::Passed);
        assert!(c.due(1, &[t("a")], now).is_empty());
        let later = now + Duration::from_secs(30);
        assert_eq!(c.due(1, &[t("a")], later), [t("a")]);
        c.record(1, &t("a"), false, later);
        assert_eq!(c.proof(1, "a", EP, later), Proof::Failed);
    }

    #[test]
    fn a_success_expires() {
        let (mut c, now) = (Checks::default(), Instant::now());
        c.due(1, &[], now);
        c.record(1, &t("a"), true, now);
        assert_eq!(c.proof(1, "a", EP, now + FRESH), Proof::Unknown);
    }

    #[test]
    fn a_new_engine_or_proxy_starts_from_zero() {
        let (mut c, now) = (Checks::default(), Instant::now());
        c.due(1, &[], now);
        c.record(1, &t("a"), true, now);
        assert_eq!(c.proof(1, "a", "198.51.100.1:80", now), Proof::Unknown);
        assert_eq!(c.proof(2, "a", EP, now), Proof::Unknown);
        assert_eq!(c.due(2, &[t("a")], now), [t("a")]);
        // a check that was still running for the old engine reports late
        c.record(1, &t("a"), true, now);
        assert_eq!(c.proof(2, "a", EP, now), Proof::Unknown);
    }

    #[test]
    fn the_longest_waiting_account_goes_first() {
        let (mut c, now) = (Checks::default(), Instant::now());
        c.due(1, &[], now);
        c.record(1, &t("a"), true, now + Duration::from_secs(5));
        c.record(1, &t("b"), true, now);
        let ids: Vec<String> = c
            .due(1, &[t("a"), t("b"), t("c")], now + Duration::from_secs(60))
            .into_iter()
            .map(|t| t.id)
            .collect();
        assert_eq!(ids, ["c", "b", "a"]);
    }
}
