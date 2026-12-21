//! Idempotent reconciler skeleton: turns intents into the minimal set of changes.

use std::collections::HashMap;

use ipplane_domain::accounts_loader::AccountId;

use crate::intent::Intent;

/// Tracks applied state; `plan` returns only intents that change something.
// TODO(wave2): drive apply/verify/rollback through the WAL journal.
#[derive(Default)]
pub struct Reconciler {
    applied: HashMap<(AccountId, String), (bool, u64)>,
}

impl Reconciler {
    /// Drop stale generations and no-op intents; record the rest as applied.
    pub fn plan(&mut self, intents: &[Intent]) -> Vec<Intent> {
        let mut out = Vec::new();
        for i in intents {
            let entry = self.applied.get(&i.key()).copied();
            if let Some((state, gen)) = entry {
                if i.gen <= gen {
                    continue;
                }
                self.applied.insert(i.key(), (i.desired, i.gen));
                if state == i.desired {
                    continue;
                }
            } else {
                self.applied.insert(i.key(), (i.desired, i.gen));
            }
            out.push(i.clone());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent::Intent;
    use ipplane_domain::accounts_loader::AccountId;

    fn it(desired: bool, gen: u64) -> Intent {
        Intent {
            account: AccountId("a".into()),
            capability: "media".into(),
            desired,
            gen,
        }
    }

    #[test]
    fn reconciler_idempotent() {
        let mut r = Reconciler::default();
        assert_eq!(r.plan(&[it(true, 1)]).len(), 1);
        assert!(r.plan(&[it(true, 2)]).is_empty());
    }

    #[test]
    fn reconciler_drops_stale_gen() {
        let mut r = Reconciler::default();
        r.plan(&[it(true, 5)]);
        assert!(r.plan(&[it(false, 4)]).is_empty());
        assert_eq!(r.plan(&[it(false, 6)]), vec![it(false, 6)]);
    }
}
