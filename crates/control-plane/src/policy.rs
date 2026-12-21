//! Wave 1 policy defaults mirroring `policy.toml`.
// TODO(wave2): policy_loader.rs — load, validate and hot-reload policy.toml.

use ipplane_domain::canary::CanaryPolicy;

/// `[blast]` section.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct BlastPolicy {
    pub threshold_pct: u8,
    pub window_secs: u64,
}

/// `[capability]` section.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct CapabilityPolicy {
    pub lease_ttl_secs: u64,
    pub coalesce_window_ms: u64,
    pub nonce_ring_size: usize,
}

/// `[bypass]` section: traffic that never goes through the account plane.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct BypassPolicy {
    pub cidrs: Vec<String>,
    pub media_udp_ports: Vec<u16>,
    pub media_tcp_ports: Vec<u16>,
}

/// Whole policy document.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
pub struct Policy {
    pub canary: CanaryPolicy,
    pub blast: BlastPolicy,
    pub capability: CapabilityPolicy,
    pub bypass: BypassPolicy,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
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
                ],
                media_udp_ports: vec![9000],
                media_tcp_ports: vec![1935],
            },
        }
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
}
