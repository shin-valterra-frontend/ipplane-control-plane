//! #18 capability lease: Ed25519-signed, short TTL (3s), nonce ring against replay.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ipplane_domain::clock::Clock;
use parking_lot::Mutex;
use rand_core::{OsRng, RngCore};

use crate::policy::CapabilityPolicy;

/// A signed, expiring permission to switch one capability ON/OFF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityLease {
    pub account: String,
    pub capability: String,
    pub on: bool,
    pub exp_unix_ms: u64,
    pub nonce: [u8; 16],
    pub sig: Vec<u8>,
}

impl CapabilityLease {
    fn signed_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(self.account.len() + self.capability.len() + 27);
        b.extend_from_slice(self.account.as_bytes());
        b.push(0);
        b.extend_from_slice(self.capability.as_bytes());
        b.push(0);
        b.push(u8::from(self.on));
        b.extend_from_slice(&self.exp_unix_ms.to_le_bytes());
        b.extend_from_slice(&self.nonce);
        b
    }
}

/// Why a lease was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LeaseError {
    #[error("lease signature invalid")]
    BadSignature,
    #[error("lease expired")]
    Expired,
    #[error("lease nonce replayed")]
    Replay,
    #[error("too many live leases; refusing rather than forgetting a live nonce")]
    RingFull,
    #[error("lease expiry is further away than the allowed TTL")]
    TtlTooLong,
}

/// Issues leases signed with the control-plane key.
pub struct LeaseIssuer {
    key: SigningKey,
    clock: Arc<dyn Clock>,
    ttl_ms: u64,
}

impl LeaseIssuer {
    /// Issuer with a lease lifetime of `ttl_ms`.
    #[must_use]
    pub fn new(key: SigningKey, clock: Arc<dyn Clock>, ttl_ms: u64) -> Self {
        Self { key, clock, ttl_ms }
    }

    /// Issuer whose TTL comes from `[capability]`, matching [`LeaseVerifier::from_policy`].
    #[must_use]
    pub fn from_policy(key: SigningKey, clock: Arc<dyn Clock>, policy: &CapabilityPolicy) -> Self {
        Self::new(key, clock, policy.lease_ttl_ms())
    }

    /// Issue a fresh lease with a random nonce.
    #[must_use]
    pub fn issue(&self, account: &str, capability: &str, on: bool) -> CapabilityLease {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let mut lease = CapabilityLease {
            account: account.to_owned(),
            capability: capability.to_owned(),
            on,
            exp_unix_ms: self.clock.now_unix_ms().saturating_add(self.ttl_ms),
            nonce,
            sig: Vec::new(),
        };
        lease.sig = self.key.sign(&lease.signed_bytes()).to_bytes().to_vec();
        lease
    }
}

/// Nonces of leases that have not expired yet. Entries leave only by expiry, never by count,
/// so a live nonce can never be replayed; when full of live nonces, verification fails closed.
struct NonceRing {
    cap: usize,
    order: VecDeque<([u8; 16], u64)>,
    seen: HashSet<[u8; 16]>,
}

/// Verifies leases: signature, then expiry, then nonce replay.
pub struct LeaseVerifier {
    key: VerifyingKey,
    clock: Arc<dyn Clock>,
    max_ttl_ms: u64,
    ring: Mutex<NonceRing>,
}

impl LeaseVerifier {
    /// Verifier holding up to `ring_size` live nonces (policy: 1000) and accepting leases that
    /// expire at most `max_ttl_ms` from now (policy: 3000).
    #[must_use]
    pub fn new(
        key: VerifyingKey,
        clock: Arc<dyn Clock>,
        ring_size: usize,
        max_ttl_ms: u64,
    ) -> Self {
        Self {
            key,
            clock,
            max_ttl_ms,
            ring: Mutex::new(NonceRing {
                cap: ring_size.max(1),
                order: VecDeque::new(),
                seen: HashSet::new(),
            }),
        }
    }

    /// Verifier whose ring size and maximum TTL come from `[capability]`, matching
    /// [`LeaseIssuer::from_policy`] so the two sides can never disagree on the TTL.
    #[must_use]
    pub fn from_policy(
        key: VerifyingKey,
        clock: Arc<dyn Clock>,
        policy: &CapabilityPolicy,
    ) -> Self {
        Self::new(key, clock, policy.nonce_ring_size, policy.lease_ttl_ms())
    }

    /// Accept a lease once.
    ///
    /// # Errors
    /// [`LeaseError::BadSignature`] if the signature does not cover the fields,
    /// [`LeaseError::Expired`] once `now >= exp_unix_ms`, [`LeaseError::Replay`] for a seen nonce,
    /// [`LeaseError::RingFull`] when `ring_size` unexpired leases are already held,
    /// [`LeaseError::TtlTooLong`] when `exp_unix_ms - now > max_ttl_ms`.
    pub fn verify(&self, lease: &CapabilityLease) -> Result<(), LeaseError> {
        let sig = Signature::from_slice(&lease.sig).map_err(|_| LeaseError::BadSignature)?;
        self.key
            .verify(&lease.signed_bytes(), &sig)
            .map_err(|_| LeaseError::BadSignature)?;
        let now = self.clock.now_unix_ms();
        if lease.exp_unix_ms.saturating_sub(now) > self.max_ttl_ms {
            return Err(LeaseError::TtlTooLong);
        }
        if now >= lease.exp_unix_ms {
            return Err(LeaseError::Expired);
        }
        let mut ring = self.ring.lock();
        while ring.order.front().is_some_and(|&(_, exp)| exp <= now) {
            if let Some((old, _)) = ring.order.pop_front() {
                ring.seen.remove(&old);
            }
        }
        if ring.seen.contains(&lease.nonce) {
            return Err(LeaseError::Replay);
        }
        if ring.order.len() >= ring.cap {
            return Err(LeaseError::RingFull);
        }
        ring.seen.insert(lease.nonce);
        // Keep the queue ordered by expiry so purging from the front is exact.
        let pos = ring
            .order
            .partition_point(|&(_, exp)| exp <= lease.exp_unix_ms);
        ring.order.insert(pos, (lease.nonce, lease.exp_unix_ms));
        Ok(())
    }
}
