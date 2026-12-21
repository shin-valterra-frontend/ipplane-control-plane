//! #13 quarantine scope: only the Account plane may be quarantined; Control and Media are protected.

use crate::accounts_loader::AccountId;

/// Plane a quarantine request targets.
#[derive(Debug, Clone, Copy)]
pub enum QuarantineScope {
    Account,
    Media,
    Control,
}

/// Why a quarantine request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuarantineError {
    #[error("control and media planes are never quarantined")]
    ProtectedPlane,
}

/// An accepted quarantine of one account's plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineOrder {
    pub account: AccountId,
}

/// Quarantine `account` on the given plane.
///
/// # Errors
/// Returns [`QuarantineError::ProtectedPlane`] for `Media` or `Control`.
pub fn quarantine(
    scope: QuarantineScope,
    account: &AccountId,
) -> Result<QuarantineOrder, QuarantineError> {
    match scope {
        QuarantineScope::Account => Ok(QuarantineOrder {
            account: account.clone(),
        }),
        QuarantineScope::Media | QuarantineScope::Control => Err(QuarantineError::ProtectedPlane),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acc() -> AccountId {
        AccountId("acc_us_01".into())
    }

    #[test]
    fn quarantine_account_ok() {
        let o = quarantine(QuarantineScope::Account, &acc()).unwrap();
        assert_eq!(o.account, acc());
    }

    #[test]
    fn quarantine_control_err() {
        assert_eq!(
            quarantine(QuarantineScope::Control, &acc()).unwrap_err(),
            QuarantineError::ProtectedPlane
        );
    }

    #[test]
    fn quarantine_media_err() {
        assert_eq!(
            quarantine(QuarantineScope::Media, &acc()).unwrap_err(),
            QuarantineError::ProtectedPlane
        );
    }
}
