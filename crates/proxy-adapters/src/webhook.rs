//! L2 webhook: HMAC-SHA256 signature verification (constant-time).

use hmac::{Hmac, Mac};
use ipplane_domain::challenge::{ChallengeClassifier, Vote};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Hex-encoded HMAC-SHA256 of `body` under `secret`.
#[must_use]
pub fn sign(secret: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time check of a hex signature; malformed hex is simply invalid.
#[must_use]
pub fn verify_signature(secret: &[u8], body: &[u8], sig_hex: &str) -> bool {
    let Ok(sig) = hex::decode(sig_hex) else {
        return false;
    };
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

/// Verify a webhook delivery and turn it into an L2 vote.
#[must_use]
pub fn webhook_vote(
    classifier: &ChallengeClassifier,
    secret: &[u8],
    body: &str,
    sig_hex: &str,
) -> Vote {
    classifier.record_webhook(verify_signature(secret, body.as_bytes(), sig_hex), body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"secret-key";

    #[test]
    fn sign_verify_roundtrip() {
        let sig = sign(KEY, b"payload");
        assert_eq!(sig.len(), 64);
        assert!(verify_signature(KEY, b"payload", &sig));
    }

    #[test]
    fn tampered_body_fails() {
        let sig = sign(KEY, b"payload");
        assert!(!verify_signature(KEY, b"payloaX", &sig));
    }

    #[test]
    fn bad_hex_fails() {
        assert!(!verify_signature(KEY, b"payload", "zz-not-hex"));
    }

    #[test]
    fn wrong_secret_fails() {
        let sig = sign(KEY, b"payload");
        assert!(!verify_signature(b"other", b"payload", &sig));
    }

    #[test]
    fn webhook_vote_requires_valid_sig() {
        let c = ipplane_domain::challenge::ChallengeClassifier::new();
        let body = "{\"challenge\":true}";
        let good = sign(KEY, body.as_bytes());
        assert!(webhook_vote(&c, KEY, body, &good).l2_webhook);
        assert!(!webhook_vote(&c, KEY, body, "00").l2_webhook);
    }
}
