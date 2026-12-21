//! #14 Canary Batch Guard: brake levels, recovery, 5% canary split, ASN isolator.

use ipplane_domain::accounts_loader::{AccountId, Asn};
use ipplane_domain::asn_cache::AsnIsolator;
use ipplane_domain::canary::{CanaryGuard, CanaryPolicy, ThrottleHit};
use ipplane_domain::queue::{plan_batch, ConcurrencyController};

const S: u64 = 1_000;

fn guard() -> CanaryGuard {
    CanaryGuard::new(CanaryPolicy::default())
}

#[test]
fn starts_unbraked() {
    assert!((guard().current_brake() - 1.0).abs() < 1e-9);
}

#[test]
fn one_hit_brakes_to_0_7() {
    let mut g = guard();
    g.record_hit(ThrottleHit::Http429, 0);
    assert!((g.current_brake() - 0.7).abs() < 1e-9);
}

#[test]
fn two_hits_in_60s_brake_0_5() {
    let mut g = guard();
    g.record_hit(ThrottleHit::Http429, 0);
    g.record_hit(ThrottleHit::LatencySpike, 50 * S);
    assert!((g.current_brake() - 0.5).abs() < 1e-9);
}

#[test]
fn three_hits_in_120s_brake_0_3() {
    let mut g = guard();
    g.record_hit(ThrottleHit::Http429, 0);
    g.record_hit(ThrottleHit::ErrorRate, 70 * S);
    g.record_hit(ThrottleHit::Http429, 110 * S);
    assert!((g.current_brake() - 0.3).abs() < 1e-9);
}

#[test]
fn old_hits_outside_window_ignored() {
    let mut g = CanaryGuard::new(CanaryPolicy {
        recovery_interval_secs: 10_000,
        ..CanaryPolicy::default()
    });
    g.record_hit(ThrottleHit::Http429, 0);
    g.record_hit(ThrottleHit::Http429, 200 * S);
    // only one hit inside any window → stays at the 1-hit level
    assert!((g.current_brake() - 0.7).abs() < 1e-9);
}

#[test]
fn recovers_0_1_per_minute_to_1_0() {
    let mut g = guard();
    for t in [0, 10, 20] {
        g.record_hit(ThrottleHit::Http429, t * S);
    }
    assert!((g.current_brake() - 0.3).abs() < 1e-9);
    g.maybe_recover(80 * S);
    assert!((g.current_brake() - 0.4).abs() < 1e-9);
    g.maybe_recover(20 * S + 7 * 60 * S + 30 * S);
    assert!((g.current_brake() - 1.0).abs() < 1e-9);
    g.maybe_recover(10_000 * S);
    assert!((g.current_brake() - 1.0).abs() < 1e-9);
}

#[test]
fn no_recovery_before_interval() {
    let mut g = guard();
    g.record_hit(ThrottleHit::Http429, 0);
    g.maybe_recover(59 * S);
    assert!((g.current_brake() - 0.7).abs() < 1e-9);
}

#[test]
fn effective_concurrency_scales() {
    assert_eq!(
        ConcurrencyController {
            base: 20,
            brake: 0.5
        }
        .effective(),
        10
    );
    assert_eq!(
        ConcurrencyController {
            base: 10,
            brake: 0.3
        }
        .effective(),
        3
    );
    assert_eq!(
        ConcurrencyController {
            base: 2,
            brake: 0.3
        }
        .effective(),
        1
    );
    assert_eq!(
        ConcurrencyController {
            base: 0,
            brake: 1.0
        }
        .effective(),
        0
    );
}

#[test]
fn canary_is_5_percent_min_1() {
    let ids: Vec<AccountId> = (0..40).map(|i| AccountId(format!("a{i}"))).collect();
    let p = plan_batch(&ids, 5);
    assert_eq!((p.canary.len(), p.main.len()), (2, 38));
    assert_eq!(plan_batch(&ids[..3], 5).canary.len(), 1);
    assert!(plan_batch(&[], 5).canary.is_empty());
}

#[test]
fn asn_isolated_after_threshold() {
    let mut iso = AsnIsolator::new(3, 120 * S);
    for t in 0..3 {
        assert!(!iso.is_isolated(Asn(7922), t * S));
        iso.record_throttle(Asn(7922), t * S);
    }
    assert!(iso.is_isolated(Asn(7922), 3 * S));
    assert!(!iso.is_isolated(Asn(7922), 200 * S));
}

#[test]
fn asn_other_unaffected() {
    let mut iso = AsnIsolator::new(1, 120 * S);
    iso.record_throttle(Asn(7922), 0);
    assert!(!iso.is_isolated(Asn(577), 0));
}
