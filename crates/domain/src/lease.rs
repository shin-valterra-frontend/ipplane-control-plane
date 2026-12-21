//! F4 region/ASN lease guards: an IMMUTABLE_ISLAND account (`locked_region = true`) never moves.

use crate::accounts_loader::Account;
use crate::error::FlipError;

/// # Errors
/// Trả `Err(FlipError::ImmutableIsland)` nếu `acc.locked_region == true`.
pub fn ensure_flippable(acc: &Account) -> Result<(), FlipError> {
    if acc.locked_region {
        Err(FlipError::ImmutableIsland)
    } else {
        Ok(())
    }
}

/// Guard a flip from `from` to `to`: same region, different ASN, never a locked account.
///
/// # Errors
/// [`FlipError::ImmutableIsland`] if either side is locked, [`FlipError::CrossRegion`] if the
/// regions differ, [`FlipError::SameAsn`] if both use the same ASN.
pub fn ensure_flip_allowed(from: &Account, to: &Account) -> Result<(), FlipError> {
    ensure_flippable(from)?;
    ensure_flippable(to)?;
    if from.region != to.region {
        return Err(FlipError::CrossRegion);
    }
    if from.asn == to.asn {
        return Err(FlipError::SameAsn);
    }
    Ok(())
}

/// Guard pre-warming a standby path for `acc` (#12 lands in Wave 2; the F4 guard is enforced now).
///
/// # Errors
/// [`FlipError::ImmutableIsland`] if `acc` is locked.
pub fn ensure_prewarmable(acc: &Account) -> Result<(), FlipError> {
    ensure_flippable(acc)
}

/// Guard demoting `acc` out of its current egress.
///
/// # Errors
/// [`FlipError::ImmutableIsland`] if `acc` is locked.
pub fn ensure_demotable(acc: &Account) -> Result<(), FlipError> {
    ensure_flippable(acc)
}
