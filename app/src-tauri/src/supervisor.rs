//! When to bring a crashed engine back, and when to stop trying. Pure bookkeeping: the caller
//! detects the crash, starts processes and passes the time in.

use std::time::{Duration, Instant};

/// Wait before each restart; its length is the number of restarts allowed per [`WINDOW`].
const DELAYS: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];
/// A crash older than this no longer counts.
const WINDOW: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Crash {
    /// Restart number `attempt` of `max` follows after a pause.
    Retry { attempt: usize, max: usize },
    /// Too many crashes: the fleet stays off until the operator turns it on again.
    GaveUp,
    /// The fleet is meant to be off; nothing to do.
    Ignored,
}

#[derive(Default)]
pub struct Supervisor {
    /// The operator wants the fleet on.
    desired: bool,
    /// Changes whenever the engine is started, stopped or lost, so results that belong to a
    /// previous engine can be recognized and dropped.
    epoch: u64,
    crashes: Vec<Instant>,
    retry_at: Option<Instant>,
    /// Why the fleet is down although the operator turned it on.
    fault: Option<String>,
    /// Accounts out of service when last seen; a new engine must not reopen their lanes.
    dead: Vec<String>,
}

impl Supervisor {
    pub fn desired(&self) -> bool {
        self.desired
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn fault(&self) -> Option<&str> {
        self.fault.as_deref()
    }

    pub fn dead(&self) -> &[String] {
        &self.dead
    }

    pub fn set_dead(&mut self, ids: Vec<String>) {
        self.dead = ids;
    }

    /// The operator started the engine: a clean slate.
    pub fn started(&mut self) {
        *self = Self {
            desired: true,
            epoch: self.epoch + 1,
            ..Self::default()
        };
    }

    /// The operator turned the fleet off; pending restarts are cancelled.
    pub fn stopped(&mut self) {
        *self = Self {
            epoch: self.epoch + 1,
            ..Self::default()
        };
    }

    /// The engine died, hung, or a restart failed because of `why`.
    pub fn crashed(&mut self, now: Instant, why: &str) -> Crash {
        if !self.desired {
            return Crash::Ignored;
        }
        self.epoch += 1;
        self.crashes
            .retain(|t| now.saturating_duration_since(*t) < WINDOW);
        let n = self.crashes.len();
        let Some(delay) = DELAYS.get(n) else {
            self.desired = false;
            self.retry_at = None;
            self.fault = Some(format!(
                "Engine dừng {} lần trong 15 phút nên đã ngừng tự bật lại. Lý do cuối: {why}",
                n + 1
            ));
            return Crash::GaveUp;
        };
        self.crashes.push(now);
        self.retry_at = Some(now + *delay);
        Crash::Retry {
            attempt: n + 1,
            max: DELAYS.len(),
        }
    }

    /// The epoch to restart for, when a restart is due.
    pub fn due(&self, now: Instant) -> Option<u64> {
        (self.desired && self.retry_at.is_some_and(|t| now >= t)).then_some(self.epoch)
    }

    /// A restart begun in `epoch` has a running engine. False when the operator turned the fleet
    /// off or on meanwhile: the new engine must then be thrown away.
    pub fn restarted(&mut self, epoch: u64) -> bool {
        if !self.desired || self.epoch != epoch {
            return false;
        }
        self.epoch += 1;
        self.retry_at = None;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> Supervisor {
        let mut s = Supervisor::default();
        s.started();
        s
    }

    #[test]
    fn a_crash_is_retried_after_a_growing_pause() {
        let mut s = on();
        let mut now = Instant::now();
        for (n, d) in DELAYS.iter().enumerate() {
            assert_eq!(
                s.crashed(now, "x"),
                Crash::Retry {
                    attempt: n + 1,
                    max: 5
                }
            );
            assert_eq!(s.due(now), None, "never at once");
            now += *d;
            let e = s.due(now).expect("due after the pause");
            assert!(s.restarted(e));
            assert_eq!(s.due(now), None);
        }
    }

    #[test]
    fn it_gives_up_after_five_restarts_and_says_why() {
        let mut s = on();
        let now = Instant::now();
        for _ in 0..5 {
            assert!(matches!(s.crashed(now, "x"), Crash::Retry { .. }));
        }
        assert_eq!(s.crashed(now, "WFP từ chối"), Crash::GaveUp);
        assert!(!s.desired());
        assert!(s.fault().unwrap().contains("WFP từ chối"));
        assert_eq!(s.due(now + WINDOW), None);
        assert_eq!(s.crashed(now, "x"), Crash::Ignored);
        // the operator can always try again
        s.started();
        assert!(s.fault().is_none());
        assert!(matches!(
            s.crashed(now, "x"),
            Crash::Retry { attempt: 1, .. }
        ));
    }

    #[test]
    fn old_crashes_are_forgotten() {
        let mut s = on();
        let now = Instant::now();
        for _ in 0..5 {
            s.crashed(now, "x");
        }
        assert!(matches!(
            s.crashed(now + WINDOW, "x"),
            Crash::Retry { attempt: 1, .. }
        ));
    }

    #[test]
    fn off_cancels_a_pending_restart_and_one_already_under_way() {
        let mut s = on();
        let now = Instant::now();
        s.crashed(now, "x");
        let e = s.due(now + DELAYS[0]).unwrap();
        s.stopped();
        assert_eq!(s.due(now + DELAYS[0]), None);
        assert!(!s.restarted(e));
        // off and on again: the restart of the old run still does not count
        s.started();
        assert!(!s.restarted(e));
    }

    #[test]
    fn every_change_of_engine_changes_the_epoch_and_dead_accounts_survive_a_crash() {
        let mut s = on();
        s.set_dead(vec!["fb_1".into()]);
        let a = s.epoch();
        s.crashed(Instant::now(), "x");
        assert_ne!(s.epoch(), a);
        assert_eq!(s.dead(), ["fb_1"]);
        s.stopped();
        assert!(s.dead().is_empty());
    }
}
