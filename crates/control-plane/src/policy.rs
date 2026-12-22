//! Wave 1 policy defaults mirroring `policy.toml`.
// Loading + validation lives in `policy_loader.rs`. TODO(wave3): hot-reload.

use ipplane_domain::canary::CanaryPolicy;
use ipplane_domain::error::DomainError;
use ipplane_domain::quarantine::BypassSet;

/// `[blast]` section.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlastPolicy {
    pub threshold_pct: u8,
    pub window_secs: u64,
}

/// `[capability]` section.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityPolicy {
    pub lease_ttl_secs: u64,
    pub coalesce_window_ms: u64,
    pub nonce_ring_size: usize,
}

impl CapabilityPolicy {
    /// Lease lifetime in milliseconds: the single source of truth for both the issuer's TTL and
    /// the verifier's maximum accepted TTL.
    #[must_use]
    pub fn lease_ttl_ms(&self) -> u64 {
        self.lease_ttl_secs.saturating_mul(1_000)
    }
}

/// `[bypass]` section: traffic that never goes through the account plane.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BypassPolicy {
    pub cidrs: Vec<String>,
    pub media_udp_ports: Vec<u16>,
    pub media_tcp_ports: Vec<u16>,
}

/// Whole policy document.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// When true, a missing GeoIP database or a country mismatch blocks (exit 2) instead of warning.
    #[serde(default)]
    pub strict_geo: bool,
    pub canary: CanaryPolicy,
    pub blast: BlastPolicy,
    pub capability: CapabilityPolicy,
    pub bypass: BypassPolicy,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            strict_geo: false,
            canary: CanaryPolicy::default(),
            blast: BlastPolicy {
                threshold_pct: 10,
                window_secs: 3600,
            },
            capability: CapabilityPolicy {
                lease_ttl_secs: 3,
                coalesce_window_ms: 200,
                nonce_ring_size: 1000,
            },
            bypass: BypassPolicy {
                cidrs: vec![
                    "100.64.0.0/10".into(),
                    "192.168.0.0/16".into(),
                    "10.0.0.0/8".into(),
                    "fd7a:115c:a1e0::/48".into(),
                ],
                media_udp_ports: vec![9000],
                media_tcp_ports: vec![1935],
            },
        }
    }
}

/// Invalid policy values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("invalid policy: {0}")]
    Invalid(String),
}

impl Policy {
    /// Parsed bypass set (CIDRs + media ports) from `[bypass]`.
    ///
    /// # Errors
    /// [`DomainError::Parse`] if a CIDR in `bypass.cidrs` is invalid.
    pub fn bypass_set(&self) -> Result<BypassSet, DomainError> {
        BypassSet::from_policy(
            &self.bypass.cidrs,
            &self.bypass.media_udp_ports,
            &self.bypass.media_tcp_ports,
        )
    }

    /// Check value ranges that the TOML schema cannot express.
    ///
    /// # Errors
    /// [`PolicyError::Invalid`] when `blast.threshold_pct` is outside `1..=100`, a bypass CIDR
    /// is malformed, or a bypass CIDR is `/0` (which would put every flow on the Control plane).
    pub fn validate(&self) -> Result<(), PolicyError> {
        let bypass = self
            .bypass_set()
            .map_err(|e| PolicyError::Invalid(e.to_string()))?;
        if let Some(c) = bypass.cidrs().iter().find(|c| c.prefix == 0) {
            return Err(PolicyError::Invalid(format!(
                "bypass CIDR {c} is /0 and would disable quarantine"
            )));
        }
        if !(1..=100).contains(&self.blast.threshold_pct) {
            return Err(PolicyError::Invalid(format!(
                "blast.threshold_pct must be 1..=100, got {}",
                self.blast.threshold_pct
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_default_matches_file() {
        let p: Policy = toml::from_str(include_str!("../../../policy.toml")).unwrap();
        assert_eq!(p, Policy::default());
    }

    #[test]
    fn validate_accepts_default() {
        assert_eq!(Policy::default().validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_zero_threshold() {
        let mut p = Policy::default();
        p.blast.threshold_pct = 0;
        assert!(
            matches!(p.validate(), Err(PolicyError::Invalid(m)) if m.contains("threshold_pct"))
        );
    }

    #[test]
    fn validate_rejects_over_100() {
        let mut p = Policy::default();
        p.blast.threshold_pct = 101;
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_bypass_set_from_default() {
        use ipplane_domain::quarantine::{Plane, Proto};
        let b = Policy::default().bypass_set().unwrap();
        assert_eq!(
            b.plane_of("100.64.0.1".parse().unwrap(), Proto::Tcp, 1),
            Plane::Control
        );
        assert_eq!(
            b.plane_of("8.8.8.8".parse().unwrap(), Proto::Tcp, 1935),
            Plane::Media
        );
    }

    #[test]
    fn validate_rejects_zero_prefix_cidr() {
        let mut p = Policy::default();
        p.bypass.cidrs.push("0.0.0.0/0".into());
        assert!(matches!(p.validate(), Err(PolicyError::Invalid(m)) if m.contains("/0")));
    }

    #[test]
    fn validate_rejects_bad_cidr() {
        let mut p = Policy::default();
        p.bypass.cidrs = vec!["10.0.0.0".into()];
        assert!(p.validate().is_err());
    }
}
