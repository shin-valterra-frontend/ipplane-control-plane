//! WFP filter priorities for the asymmetric split-plane (#13). Wave 1: pure stub, no FFI.

use ipplane_domain::blast::BlastRadiusCap;
use ipplane_domain::quarantine::QuarantineScope;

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

    /// Whether the blast-radius cap may match rules of this priority.
    #[must_use]
    pub fn blast_eligible(self) -> bool {
        BlastRadiusCap::applies_to_priority(self.weight())
    }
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
}
