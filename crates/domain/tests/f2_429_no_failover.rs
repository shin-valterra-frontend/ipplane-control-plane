//! F2: HTTP 429 is Throttle (brake), never NET_FAIL / failover.

use std::time::Duration;

use ipplane_domain::canary::{CanaryGuard, CanaryPolicy, ThrottleHit};
use ipplane_domain::challenge::ChallengeClassifier;
use ipplane_domain::error::{NetFailKind, Signal};
use ipplane_domain::queue::ConcurrencyController;
use ipplane_domain::session_state::{next_state, SessionState};
use proptest::prelude::*;

fn throttle(hit_count: u32) -> Signal {
    Signal::Throttle {
        retry_after: Some(Duration::from_secs(30)),
        hit_count,
    }
}

#[test]
fn throttle_keeps_active() {
    assert_eq!(
        next_state(SessionState::Active, &throttle(1)),
        SessionState::Active
    );
}

#[test]
fn netfail_triggers_failover() {
    let s = Signal::NetFail {
        kind: NetFailKind::Timeout,
    };
    assert_eq!(next_state(SessionState::Active, &s), SessionState::Failover);
}

#[test]
fn http_429_not_classified_as_challenge() {
    assert!(ChallengeClassifier::new()
        .classify_http(429, "captcha")
        .is_none());
}

#[test]
fn canary_429_brakes_main_batch() {
    let mut g = CanaryGuard::new(CanaryPolicy::default());
    g.record_hit(ThrottleHit::Http429, 0);
    let main = ConcurrencyController {
        base: 20,
        brake: g.current_brake(),
    };
    assert_eq!(main.effective(), 14);
    assert_eq!(
        next_state(SessionState::Active, &throttle(1)),
        SessionState::Active
    );
}

proptest! {
    #[test]
    fn throttle_any_hit_count_never_failover(hits in any::<u32>(), secs in proptest::option::of(0u64..86_400)) {
        let s = Signal::Throttle { retry_after: secs.map(Duration::from_secs), hit_count: hits };
        prop_assert_ne!(next_state(SessionState::Active, &s), SessionState::Failover);
    }
}
