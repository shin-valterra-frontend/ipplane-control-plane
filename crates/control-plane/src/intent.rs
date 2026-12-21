//! Desired-state intents (skeleton).

use ipplane_domain::accounts_loader::AccountId;

/// Desired state of one capability on one account, versioned by `gen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    pub account: AccountId,
    pub capability: String,
    pub desired: bool,
    pub gen: u64,
}

impl Intent {
    /// Identity of the thing this intent controls.
    #[must_use]
    pub fn key(&self) -> (AccountId, String) {
        (self.account.clone(), self.capability.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipplane_domain::accounts_loader::AccountId;

    #[test]
    fn intent_roundtrip() {
        let i = Intent {
            account: AccountId("a".into()),
            capability: "media".into(),
            desired: true,
            gen: 3,
        };
        assert_eq!(i.clone(), i);
        assert_eq!(i.key(), (AccountId("a".into()), "media".to_string()));
    }
}
