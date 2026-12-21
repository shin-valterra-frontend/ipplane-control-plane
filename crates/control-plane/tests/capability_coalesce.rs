//! #18 capability lease (Ed25519, TTL 3s, nonce ring) + 200ms coalescing.

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use ipplane_control_plane::capability::{LeaseError, LeaseIssuer, LeaseVerifier};
use ipplane_control_plane::coalesce::{CoalesceWindow, Coalescer};
use ipplane_domain::clock::ManualClock;
use rand_core::OsRng;

fn pair(ring: usize) -> (LeaseIssuer, LeaseVerifier, ManualClock) {
    let clock = ManualClock::new(1_000_000);
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    (
        LeaseIssuer::new(sk, Arc::new(clock.clone()), 3_000),
        LeaseVerifier::new(vk, Arc::new(clock.clone()), ring, 3_000),
        clock,
    )
}

#[test]
fn lease_valid_within_ttl() {
    let (i, v, c) = pair(1000);
    let l = i.issue("acc_us_01", "media", true);
    assert_eq!(l.exp_unix_ms, 1_003_000);
    c.advance(2_999);
    assert_eq!(v.verify(&l), Ok(()));
}

#[test]
fn lease_expired_after_3s() {
    let (i, v, c) = pair(1000);
    let l = i.issue("acc_us_01", "media", true);
    c.advance(3_000);
    assert_eq!(v.verify(&l), Err(LeaseError::Expired));
}

#[test]
fn nonce_replay_rejected() {
    let (i, v, _c) = pair(1000);
    let l = i.issue("acc_us_01", "media", true);
    assert_eq!(v.verify(&l), Ok(()));
    assert_eq!(v.verify(&l), Err(LeaseError::Replay));
}

#[test]
fn tampered_lease_rejected() {
    let (i, v, _c) = pair(1000);
    let mut l = i.issue("acc_us_01", "media", false);
    l.on = true;
    assert_eq!(v.verify(&l), Err(LeaseError::BadSignature));
    let mut l2 = i.issue("acc_us_01", "media", false);
    l2.exp_unix_ms += 60_000;
    assert_eq!(v.verify(&l2), Err(LeaseError::BadSignature));
}

#[test]
fn evicted_nonce_still_expired() {
    let (i, v, c) = pair(2);
    let old = i.issue("a", "media", true);
    assert_eq!(v.verify(&old), Ok(()));
    c.advance(3_000);
    for _ in 0..2 {
        assert_eq!(v.verify(&i.issue("a", "media", true)), Ok(()));
    }
    assert_eq!(v.verify(&old), Err(LeaseError::Expired));
}

#[test]
fn burst_cannot_evict_live_nonce() {
    let (i, v, _c) = pair(2);
    let first = i.issue("a", "media", true);
    assert_eq!(v.verify(&first), Ok(()));
    assert_eq!(v.verify(&i.issue("a", "media", true)), Ok(()));
    assert_eq!(
        v.verify(&i.issue("a", "media", true)),
        Err(LeaseError::RingFull)
    );
    assert_eq!(v.verify(&first), Err(LeaseError::Replay));
}

#[test]
fn coalesce_on_off_on_is_on() {
    assert_eq!(
        CoalesceWindow { window_ms: 200 }.coalesce(&[true, false, true], 9),
        (true, 9)
    );
    assert_eq!(
        CoalesceWindow { window_ms: 200 }.coalesce(&[true, false], 4),
        (false, 4)
    );
}

#[test]
fn coalesce_empty_is_off() {
    assert_eq!(
        CoalesceWindow { window_ms: 200 }.coalesce(&[], 7),
        (false, 7)
    );
}

#[test]
fn coalescer_waits_200ms() {
    let mut c = Coalescer::new(200);
    let g = c.push(true, 0);
    assert_eq!(c.poll(199), None);
    assert_eq!(c.poll(200), Some((true, g)));
    assert_eq!(c.poll(500), None);
}

#[test]
fn coalescer_burst_emits_once() {
    let mut c = Coalescer::new(200);
    c.push(true, 0);
    c.push(false, 50);
    let g = c.push(true, 150);
    assert_eq!(c.poll(300), None);
    assert_eq!(c.poll(350), Some((true, g)));
    assert_eq!(g, 3);
}

#[test]
fn coalescer_flushes_continuous_burst_at_max_latency() {
    let mut c = Coalescer::new(200);
    let mut last = 0;
    let mut emitted = None;
    for t in (0..=2_000).step_by(100) {
        last = c.push(t % 200 == 0, t);
        if let Some(e) = c.poll(t) {
            emitted = Some((t, e));
            break;
        }
    }
    let (at, (_, gen)) = emitted.expect("continuous toggling must still emit");
    assert_eq!(at, 1_000);
    assert_eq!(gen, last);
}

#[test]
fn coalescer_default_max_latency_is_5x_window() {
    assert_eq!(Coalescer::new(200).max_latency_ms(), 1_000);
    assert_eq!(
        Coalescer::new(200).with_max_latency(300).max_latency_ms(),
        300
    );
}

#[test]
fn lease_with_far_future_exp_rejected() {
    let clock = ManualClock::new(0);
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    let long = LeaseIssuer::new(sk, Arc::new(clock.clone()), 3_600_000).issue("a", "media", true);
    let v = LeaseVerifier::new(vk, Arc::new(clock), 1000, 3_000);
    assert_eq!(v.verify(&long), Err(LeaseError::TtlTooLong));
}

#[test]
fn lease_at_exact_max_ttl_ok() {
    let (i, v, _c) = pair(1000);
    assert_eq!(v.verify(&i.issue("a", "media", true)), Ok(()));
}

#[test]
fn with_max_latency_clamped_to_window() {
    assert_eq!(
        Coalescer::new(200).with_max_latency(0).max_latency_ms(),
        200
    );
}

#[test]
fn issuer_and_verifier_share_policy_ttl() {
    use ipplane_control_plane::policy::Policy;
    let mut policy = Policy::default();
    policy.capability.lease_ttl_secs = 5;
    let clock = ManualClock::new(10_000);
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    let i = LeaseIssuer::from_policy(sk, Arc::new(clock.clone()), &policy.capability);
    let v = LeaseVerifier::from_policy(vk, Arc::new(clock.clone()), &policy.capability);
    let l = i.issue("a", "media", true);
    assert_eq!(l.exp_unix_ms, 15_000);
    assert_eq!(v.verify(&l), Ok(()));
    clock.advance(5_000);
    assert_eq!(v.verify(&i.issue("a", "media", false)), Ok(()));
}

#[test]
fn default_policy_ttl_is_3s() {
    use ipplane_control_plane::policy::Policy;
    assert_eq!(Policy::default().capability.lease_ttl_ms(), 3_000);
}
