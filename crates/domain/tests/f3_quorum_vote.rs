//! F3: quorum vote over the 8 combinations of (L1 DOM, L2 webhook, L3 HTTP).

use ipplane_domain::challenge::{classify, ChallengeOutcome, Vote};
use ipplane_domain::error::{Quorum, SoftReason};
use proptest::prelude::*;

fn v(l1_dom: bool, l2_webhook: bool, l3_http: bool) -> ChallengeOutcome {
    classify(Vote {
        l1_dom,
        l2_webhook,
        l3_http,
    })
}

#[test]
fn none_of_three_is_none() {
    assert_eq!(v(false, false, false), ChallengeOutcome::None);
}
#[test]
fn dom_only_is_soft() {
    assert_eq!(
        v(true, false, false),
        ChallengeOutcome::Soft(SoftReason::SingleSource)
    );
}
#[test]
fn http_only_is_soft() {
    assert_eq!(
        v(false, false, true),
        ChallengeOutcome::Soft(SoftReason::SingleSource)
    );
}
#[test]
fn dom_and_http_is_two_of_three() {
    assert_eq!(
        v(true, false, true),
        ChallengeOutcome::Hard(Quorum::TwoOfThree)
    );
}
#[test]
fn webhook_only_is_hard_webhook() {
    assert_eq!(
        v(false, true, false),
        ChallengeOutcome::Hard(Quorum::Webhook)
    );
}
#[test]
fn webhook_and_dom_is_hard_webhook() {
    assert_eq!(
        v(true, true, false),
        ChallengeOutcome::Hard(Quorum::Webhook)
    );
}
#[test]
fn webhook_and_http_is_hard_webhook() {
    assert_eq!(
        v(false, true, true),
        ChallengeOutcome::Hard(Quorum::Webhook)
    );
}
#[test]
fn all_three_is_hard_webhook() {
    assert_eq!(v(true, true, true), ChallengeOutcome::Hard(Quorum::Webhook));
}

proptest! {
    #[test]
    fn dom_alone_never_hard(l1 in any::<bool>()) {
        prop_assert!(!matches!(v(l1, false, false), ChallengeOutcome::Hard(_)));
    }
}
