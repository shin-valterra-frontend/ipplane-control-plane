//! #14 batch planning: 5% canary ahead of the 95% main batch, and braked concurrency.

use crate::accounts_loader::AccountId;

/// Main-batch concurrency under the canary brake.
pub struct ConcurrencyController {
    pub base: u32,
    pub brake: f64,
}

impl ConcurrencyController {
    /// `floor(base * brake)`, at least 1 while `base > 0`.
    #[must_use]
    pub fn effective(&self) -> u32 {
        if self.base == 0 {
            return 0;
        }
        let scaled = (f64::from(self.base) * self.brake.clamp(0.0, 1.0)).floor();
        // `scaled` is within 0..=base, so the cast cannot truncate meaningfully.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let v = scaled as u32;
        v.max(1)
    }
}

/// Split of a batch into canary and main parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPlan {
    pub canary: Vec<AccountId>,
    pub main: Vec<AccountId>,
}

/// Canary = `ceil(n * pct / 100)`, at least 1 when the batch is non-empty.
#[must_use]
pub fn plan_batch(ids: &[AccountId], canary_pct: u8) -> BatchPlan {
    let n = ids.len();
    let k = if n == 0 {
        0
    } else {
        (n * usize::from(canary_pct)).div_ceil(100).clamp(1, n)
    };
    BatchPlan {
        canary: ids[..k].to_vec(),
        main: ids[k..].to_vec(),
    }
}
