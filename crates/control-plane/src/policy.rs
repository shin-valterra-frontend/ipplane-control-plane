//! Wave 1 policy defaults mirroring `policy.toml`.
// Loading + validation lives in `policy_loader.rs`. TODO(wave3): hot-reload.

use ipplane_domain::canary::CanaryPolicy;
use ipplane_domain::error::DomainError;
use ipplane_domain::quarantine::BypassSet;
use ipplane_platform::win::wfp::is_protected_app;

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

/// `[leak_guard]` section: programs that may not send UDP (QUIC, WebRTC, DNS) or IPv6 off the
/// machine while the fleet runs, except to the LAN and the bypass. Their TCP over IPv4 and their
/// local proxy port are not touched. A file without the section gets these defaults.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LeakGuardPolicy {
    pub enabled: bool,
    /// Full paths; `%NAME%` is replaced with the environment variable. Missing files are skipped.
    pub apps: Vec<String>,
}

impl Default for LeakGuardPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            apps: [
                r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
                r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
                r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
                r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
                r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
                r"%ProgramFiles%\Mozilla Firefox\firefox.exe",
                r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe",
                r"%LOCALAPPDATA%\Programs\Opera\opera.exe",
            ]
            .map(str::to_owned)
            .to_vec(),
        }
    }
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
    #[serde(default)]
    pub leak_guard: LeakGuardPolicy,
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
            leak_guard: LeakGuardPolicy::default(),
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
    /// is malformed, a bypass CIDR is `/0` (which would put every flow on the Control plane), or
    /// `leak_guard.apps` names a protected program or not a full path.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let bypass = self
            .bypass_set()
            .map_err(|e| PolicyError::Invalid(e.to_string()))?;
        if let Some(c) = bypass.cidrs().iter().find(|c| c.prefix == 0) {
            return Err(PolicyError::Invalid(format!(
                "bypass CIDR {c} is /0 and would disable quarantine"
            )));
        }
        for app in &self.leak_guard.apps {
            if is_protected_app(app) {
                return Err(PolicyError::Invalid(format!(
                    "leak_guard.apps must not name a Tailscale, OBS/SRT or IppLane program: {app}"
                )));
            }
            if !app.contains(['\\', '/']) {
                return Err(PolicyError::Invalid(format!(
                    "leak_guard.apps needs full paths, got {app}"
                )));
            }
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
    fn a_policy_file_from_an_older_version_gets_the_leak_guard() {
        let file = include_str!("../../../policy.toml");
        let old = &file[..file.find("[leak_guard]").unwrap()];
        let p: Policy = toml::from_str(old).unwrap();
        assert_eq!(p, Policy::default());
        assert!(p.leak_guard.enabled);
    }

    #[test]
    fn validate_rejects_guarding_tailscale_or_obs_and_bare_program_names() {
        for bad in [
            r"C:\Program Files\Tailscale\tailscaled.exe",
            r"%ProgramFiles%\obs-studio\bin\64bit\obs64.exe",
            "chrome.exe",
        ] {
            let mut p = Policy::default();
            p.leak_guard.apps.push(bad.into());
            assert!(
                matches!(p.validate(), Err(PolicyError::Invalid(m)) if m.contains("leak_guard")),
                "{bad}"
            );
        }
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
