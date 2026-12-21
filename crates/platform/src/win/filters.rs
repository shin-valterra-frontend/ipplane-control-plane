//! WFP filter priorities for the asymmetric split-plane (#13). Wave 1: pure stub, no FFI.

use ipplane_domain::blast::BlastRadiusCap;
use ipplane_domain::quarantine::{BypassSet, Plane, QuarantineScope};
use ipplane_domain::snapshot::RuleDescriptor;

/// Filter weight per plane: lower value = evaluated first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FilterPriority {
    Control = 10,
    Media = 20,
    Account = 30,
}

impl FilterPriority {
    /// Numeric WFP weight.
    #[must_use]
    pub fn weight(self) -> u8 {
        self as u8
    }

    /// Ownership tag for a rule on this plane (`ipplane-ctl-`, `ipplane-media-`, `ipplane-acct-`).
    #[must_use]
    pub fn tag(self, id: &str) -> String {
        let plane = match self {
            Self::Control => "ctl",
            Self::Media => "media",
            Self::Account => "acct",
        };
        format!("ipplane-{plane}-{id}")
    }

    /// Priority to quarantine for a scope; `None` for the protected Control/Media planes.
    #[must_use]
    pub fn for_quarantine(scope: QuarantineScope) -> Option<Self> {
        match scope {
            QuarantineScope::Account => Some(Self::Account),
            QuarantineScope::Media | QuarantineScope::Control => None,
        }
    }

    /// Priority that carries a traffic plane.
    #[must_use]
    pub fn from_plane(plane: Plane) -> Self {
        match plane {
            Plane::Control => Self::Control,
            Plane::Media => Self::Media,
            Plane::Account => Self::Account,
        }
    }

    /// Whether the blast-radius cap may match rules of this priority.
    #[must_use]
    pub fn blast_eligible(self) -> bool {
        BlastRadiusCap::applies_to_priority(self.weight())
    }
}

/// Rules that keep bypass traffic off the Account plane: one Control rule per CIDR, then one
/// Media rule per UDP and TCP media port. Descriptors only; the real WFP backend applies them later.
#[must_use]
pub fn plan_bypass_filters(bypass: &BypassSet) -> Vec<RuleDescriptor> {
    let rule = |plane: Plane, id: String| RuleDescriptor {
        tag: FilterPriority::from_plane(plane).tag(&id),
        id,
    };
    let mut out: Vec<RuleDescriptor> = bypass
        .cidrs()
        .iter()
        .map(|c| rule(Plane::Control, c.to_string()))
        .collect();
    out.extend(
        bypass
            .media_udp_ports()
            .iter()
            .map(|p| rule(Plane::Media, format!("udp-{p}"))),
    );
    out.extend(
        bypass
            .media_tcp_ports()
            .iter()
            .map(|p| rule(Plane::Media, format!("tcp-{p}"))),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priorities_are_10_20_30() {
        assert_eq!(FilterPriority::Control.weight(), 10);
        assert_eq!(FilterPriority::Media.weight(), 20);
        assert_eq!(FilterPriority::Account.weight(), 30);
        assert!(FilterPriority::Control < FilterPriority::Media);
    }

    #[test]
    fn control_media_never_quarantined() {
        assert_eq!(
            FilterPriority::for_quarantine(QuarantineScope::Control),
            None
        );
        assert_eq!(FilterPriority::for_quarantine(QuarantineScope::Media), None);
        assert_eq!(
            FilterPriority::for_quarantine(QuarantineScope::Account),
            Some(FilterPriority::Account)
        );
    }

    #[test]
    fn only_account_blast_eligible() {
        assert!(!FilterPriority::Control.blast_eligible());
        assert!(!FilterPriority::Media.blast_eligible());
        assert!(FilterPriority::Account.blast_eligible());
    }

    #[test]
    fn tags_have_ipplane_prefix() {
        for p in [
            FilterPriority::Control,
            FilterPriority::Media,
            FilterPriority::Account,
        ] {
            assert!(p.tag("x").starts_with(ipplane_domain::sweep::TAG_PREFIX));
        }
        assert_eq!(FilterPriority::Media.tag("srt"), "ipplane-media-srt");
    }

    fn bypass() -> ipplane_domain::quarantine::BypassSet {
        ipplane_domain::quarantine::BypassSet::from_policy(
            &["100.64.0.0/10".into(), "10.0.0.0/8".into()],
            &[9000],
            &[1935],
        )
        .unwrap()
    }

    #[test]
    fn bypass_filters_tagged_by_plane() {
        let rules = plan_bypass_filters(&bypass());
        let tags: Vec<_> = rules.iter().map(|r| r.tag.as_str()).collect();
        assert_eq!(
            tags,
            vec![
                "ipplane-ctl-100.64.0.0/10",
                "ipplane-ctl-10.0.0.0/8",
                "ipplane-media-udp-9000",
                "ipplane-media-tcp-1935"
            ]
        );
    }

    #[test]
    fn bypass_filters_never_account_priority() {
        use ipplane_domain::quarantine::Plane;
        assert_eq!(
            FilterPriority::from_plane(Plane::Control),
            FilterPriority::Control
        );
        assert_eq!(
            FilterPriority::from_plane(Plane::Media),
            FilterPriority::Media
        );
        assert!(plan_bypass_filters(&bypass())
            .iter()
            .all(|r| !r.tag.starts_with("ipplane-acct-")));
    }
}
