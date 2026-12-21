//! #4 HARD_CHALLENGE 3-tier classifier: L1 DOM + L2 webhook + L3 HTTP, decided by quorum (F3).

use regex::Regex;

use crate::error::{Quorum, Signal, SoftReason};

/// Evidence from each tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Vote {
    pub l1_dom: bool,
    pub l2_webhook: bool,
    pub l3_http: bool,
}

/// Result of the quorum vote.
#[derive(Debug, Clone, PartialEq)]
pub enum ChallengeOutcome {
    Hard(Quorum),
    Soft(SoftReason),
    None,
}

impl ChallengeOutcome {
    /// Map the outcome to a [`Signal`]; `vote` supplies the tier hit count.
    #[must_use]
    pub fn to_signal(&self, vote: Vote) -> Signal {
        match *self {
            Self::Hard(quorum) => Signal::HardChallenge {
                tier_hits: u8::from(vote.l1_dom)
                    + u8::from(vote.l2_webhook)
                    + u8::from(vote.l3_http),
                quorum,
            },
            Self::Soft(reason) => Signal::SoftChallenge { reason },
            Self::None => Signal::Healthy,
        }
    }
}

/// Quorum rule (F3):
/// - L2 webhook hợp lệ -> Hard(Quorum::Webhook)
/// - L1 AND L3 (không có L2) -> Hard(Quorum::TwoOfThree)
/// - (L1 XOR L3) AND NOT L2 -> Soft(SoftReason::SingleSource)
/// - Còn lại -> None
pub fn classify(v: Vote) -> ChallengeOutcome {
    match (v.l1_dom, v.l2_webhook, v.l3_http) {
        (_, true, _) => ChallengeOutcome::Hard(Quorum::Webhook),
        (true, false, true) => ChallengeOutcome::Hard(Quorum::TwoOfThree),
        (true, false, false) | (false, false, true) => {
            ChallengeOutcome::Soft(SoftReason::SingleSource)
        }
        (false, false, false) => ChallengeOutcome::None,
    }
}

/// Per-tier detectors with compiled patterns.
pub struct ChallengeClassifier {
    body: Regex,
    selector: Regex,
}

impl Default for ChallengeClassifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ChallengeClassifier {
    /// Build the classifier with the Wave 1 pattern set.
    #[must_use]
    pub fn new() -> Self {
        Self {
            body: Regex::new(r"(?i)captcha|cf-chl|challenge-platform|verify you are human")
                .expect("static regex"),
            selector: Regex::new(r"(?i)#challenge-form|g-recaptcha|h-captcha|captcha")
                .expect("static regex"),
        }
    }

    /// L3: only 403/503 with a challenge body counts. 429 is throttle (F2), never a challenge.
    #[must_use]
    pub fn classify_http(&self, status: u16, body: &str) -> Option<Vote> {
        ((status == 403 || status == 503) && self.body.is_match(body)).then_some(Vote {
            l3_http: true,
            ..Vote::default()
        })
    }

    /// L1: DOM selector or visible text matches a challenge widget.
    #[must_use]
    pub fn classify_dom(&self, selector: &str, text: &str) -> Option<Vote> {
        (self.selector.is_match(selector) || self.body.is_match(text)).then_some(Vote {
            l1_dom: true,
            ..Vote::default()
        })
    }

    /// L2: a webhook counts only with a valid signature and a non-empty body.
    #[must_use]
    pub fn record_webhook(&self, sig_valid: bool, body: &str) -> Vote {
        Vote {
            l2_webhook: sig_valid && !body.trim().is_empty(),
            ..Vote::default()
        }
    }

    /// Combine merged tier votes via [`classify`].
    #[must_use]
    pub fn combine(&self, v: Vote) -> ChallengeOutcome {
        classify(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Quorum, Signal};

    #[test]
    fn http_429_is_not_challenge() {
        let c = ChallengeClassifier::new();
        assert_eq!(c.classify_http(429, "captcha please slow down"), None);
    }

    #[test]
    fn http_403_captcha_is_l3() {
        let v = ChallengeClassifier::new()
            .classify_http(403, "<div class=cf-chl-widget>")
            .unwrap();
        assert!(v.l3_http && !v.l1_dom && !v.l2_webhook);
    }

    #[test]
    fn http_200_is_none() {
        assert_eq!(
            ChallengeClassifier::new().classify_http(200, "captcha"),
            None
        );
    }

    #[test]
    fn dom_recaptcha_is_l1() {
        let v = ChallengeClassifier::new()
            .classify_dom("div.g-recaptcha", "")
            .unwrap();
        assert!(v.l1_dom && !v.l3_http);
    }

    #[test]
    fn dom_plain_is_none() {
        assert_eq!(
            ChallengeClassifier::new().classify_dom("div.feed", "hello"),
            None
        );
    }

    #[test]
    fn invalid_webhook_sig_no_l2() {
        let c = ChallengeClassifier::new();
        assert!(!c.record_webhook(false, "{\"challenge\":true}").l2_webhook);
        assert!(!c.record_webhook(true, "   ").l2_webhook);
        assert!(c.record_webhook(true, "{\"challenge\":true}").l2_webhook);
    }

    #[test]
    fn to_signal_hard_counts_tiers() {
        let c = ChallengeClassifier::new();
        let vote = Vote {
            l1_dom: true,
            l2_webhook: false,
            l3_http: true,
        };
        assert_eq!(
            c.combine(vote).to_signal(vote),
            Signal::HardChallenge {
                tier_hits: 2,
                quorum: Quorum::TwoOfThree
            }
        );
    }
}
