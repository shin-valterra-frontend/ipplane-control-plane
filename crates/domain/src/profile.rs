//! #9 policy profiles/presets: named knob bundles assigned to accounts in bulk.
//!
//! Resolution precedence: exact id > id glob (`prefix*`) > region > default. Two different profiles
//! at the same specificity for one account is an error, never a silent pick.

use std::collections::BTreeMap;

use crate::accounts_loader::{Account, AccountId, Region};

/// Kill-switch behaviour of a profile (#8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KillMode {
    /// No automatic lane kill; the account is only quarantined.
    Off,
    /// Block the account's own egress lane on failure (fail-closed).
    Lane,
}

/// One bundle of knobs applied to every account that resolves to it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Share of a batch used as canary (1..=50 %).
    pub canary_pct: u8,
    /// Blast-radius threshold (1..=100 %).
    pub blast_threshold_pct: u8,
    /// Base concurrency before the canary brake (≥ 1).
    pub concurrency_base: u32,
    pub killswitch: KillMode,
    /// Whether the account may be pre-warmed (#12). Never allowed for locked accounts (F4).
    pub prewarm: bool,
    /// Probation concurrency ramp in percent: strictly ascending, ending at 100 (#15).
    pub probation_stages: Vec<u8>,
}

/// Which accounts an assignment covers: exactly one of `id` (exact or `prefix*`) or `region`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub region: Option<Region>,
}

/// `selector → profile name`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assign {
    #[serde(rename = "match")]
    pub selector: Selector,
    pub profile: String,
}

/// All profiles, the default, and the assignment rules.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presets {
    pub default: String,
    pub profiles: BTreeMap<String, Profile>,
    #[serde(default)]
    pub assign: Vec<Assign>,
}

/// Why presets are invalid or an account cannot be resolved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    #[error("unknown profile `{0}`")]
    UnknownProfile(String),
    #[error("bad selector: {0}")]
    BadSelector(String),
    #[error("profile `{profile}`: {field} out of range")]
    BadValue {
        profile: String,
        field: &'static str,
    },
    #[error("account `{}` matches both `{a}` and `{b}` at the same specificity", account.0)]
    Ambiguous {
        account: AccountId,
        a: String,
        b: String,
    },
    #[error("locked account `{}` resolved to profile `{profile}` which enables prewarm (F4)", account.0)]
    LockedWithPrewarm { account: AccountId, profile: String },
}

/// `prefix*` matches by prefix; anything else must match exactly.
#[must_use]
pub fn glob_match(pattern: &str, id: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => id.starts_with(prefix),
        None => pattern == id,
    }
}

const EXACT: u8 = 3;
const GLOB: u8 = 2;
const REGION: u8 = 1;

impl Selector {
    fn check(&self) -> Result<(), ProfileError> {
        match (&self.id, &self.region) {
            (Some(id), None) => {
                let stars = id.matches('*').count();
                if id.is_empty() || id == "*" || stars > 1 || (stars == 1 && !id.ends_with('*')) {
                    return Err(ProfileError::BadSelector(format!(
                        "id pattern `{id}` must be non-empty, not `*`, with at most one trailing `*`"
                    )));
                }
                Ok(())
            }
            (None, Some(_)) => Ok(()),
            _ => Err(ProfileError::BadSelector(
                "a selector needs exactly one of `id` or `region`".into(),
            )),
        }
    }

    /// Specificity when this selector covers `acc`, else `None`.
    fn specificity(&self, acc: &Account) -> Option<u8> {
        match (&self.id, &self.region) {
            (Some(p), None) if p.ends_with('*') => glob_match(p, &acc.id.0).then_some(GLOB),
            (Some(p), None) => (p == &acc.id.0).then_some(EXACT),
            (None, Some(r)) => (*r == acc.region).then_some(REGION),
            _ => None,
        }
    }
}

impl Profile {
    fn check(&self, name: &str) -> Result<(), ProfileError> {
        let bad = |field| ProfileError::BadValue {
            profile: name.to_owned(),
            field,
        };
        if !(1..=50).contains(&self.canary_pct) {
            return Err(bad("canary_pct"));
        }
        if !(1..=100).contains(&self.blast_threshold_pct) {
            return Err(bad("blast_threshold_pct"));
        }
        if self.concurrency_base == 0 {
            return Err(bad("concurrency_base"));
        }
        let st = &self.probation_stages;
        let ascending = st.windows(2).all(|w| w[0] < w[1]);
        if st.is_empty() || !ascending || st.first() == Some(&0) || st.last() != Some(&100) {
            return Err(bad("probation_stages"));
        }
        Ok(())
    }
}

impl Presets {
    /// Check names, selectors and every profile's value ranges.
    ///
    /// # Errors
    /// The first [`ProfileError`] found.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if !self.profiles.contains_key(&self.default) {
            return Err(ProfileError::UnknownProfile(self.default.clone()));
        }
        for (name, p) in &self.profiles {
            p.check(name)?;
        }
        for a in &self.assign {
            a.selector.check()?;
            if !self.profiles.contains_key(&a.profile) {
                return Err(ProfileError::UnknownProfile(a.profile.clone()));
            }
        }
        Ok(())
    }

    /// Profile name for `acc`: most specific assignment wins, else the default.
    ///
    /// # Errors
    /// [`ProfileError::Ambiguous`] when two different profiles tie at the highest specificity.
    pub fn resolve_name(&self, acc: &Account) -> Result<&str, ProfileError> {
        let hits: Vec<(u8, &str)> = self
            .assign
            .iter()
            .filter_map(|a| a.selector.specificity(acc).map(|s| (s, a.profile.as_str())))
            .collect();
        let Some(top) = hits.iter().map(|(s, _)| *s).max() else {
            return Ok(&self.default);
        };
        let mut names = hits.iter().filter(|(s, _)| *s == top).map(|(_, n)| *n);
        let first = names.next().unwrap_or(&self.default);
        if let Some(other) = names.find(|n| *n != first) {
            return Err(ProfileError::Ambiguous {
                account: acc.id.clone(),
                a: first.to_owned(),
                b: other.to_owned(),
            });
        }
        Ok(first)
    }

    /// Resolve every account (in order), enforcing F4: a locked account may not get a prewarm profile.
    ///
    /// # Errors
    /// Any resolution error, or [`ProfileError::LockedWithPrewarm`].
    pub fn resolve_all<'a>(
        &'a self,
        accounts: &[Account],
    ) -> Result<Vec<(AccountId, &'a str, &'a Profile)>, ProfileError> {
        accounts
            .iter()
            .map(|acc| {
                let name = self.resolve_name(acc)?;
                let profile = self
                    .profiles
                    .get(name)
                    .ok_or_else(|| ProfileError::UnknownProfile(name.to_owned()))?;
                if acc.locked_region && profile.prewarm {
                    return Err(ProfileError::LockedWithPrewarm {
                        account: acc.id.clone(),
                        profile: name.to_owned(),
                    });
                }
                Ok((acc.id.clone(), name, profile))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts_loader::{Account, AccountId, Asn, Region};

    fn profile(prewarm: bool) -> Profile {
        Profile {
            canary_pct: 5,
            blast_threshold_pct: 10,
            concurrency_base: 8,
            killswitch: KillMode::Lane,
            prewarm,
            probation_stages: vec![25, 50, 100],
        }
    }

    fn presets(assign: Vec<Assign>) -> Presets {
        Presets {
            default: "standard".into(),
            profiles: [
                ("standard".to_string(), profile(true)),
                ("island".to_string(), profile(false)),
                ("fast".to_string(), profile(true)),
            ]
            .into_iter()
            .collect(),
            assign,
        }
    }

    fn id_sel(id: &str, profile: &str) -> Assign {
        Assign {
            selector: Selector {
                id: Some(id.into()),
                region: None,
            },
            profile: profile.into(),
        }
    }

    fn region_sel(r: Region, profile: &str) -> Assign {
        Assign {
            selector: Selector {
                id: None,
                region: Some(r),
            },
            profile: profile.into(),
        }
    }

    fn acc(id: &str, region: Region, locked: bool) -> Account {
        Account {
            id: AccountId(id.into()),
            region,
            locked_region: locked,
            asn: Asn(1),
            proxy_url: "socks5://203.0.113.1:1080".into(),
            note: None,
            group: None,
            resolved_ip: None,
            pool: None,
            sample: false,
            exclude: false,
        }
    }

    #[test]
    fn precedence_exact_then_glob_then_region_then_default() {
        let p = presets(vec![
            region_sel(Region::Us, "fast"),
            id_sel("acc_us_*", "island"),
            id_sel("acc_us_01", "standard"),
        ]);
        assert_eq!(
            p.resolve_name(&acc("acc_us_01", Region::Us, false))
                .unwrap(),
            "standard"
        );
        assert_eq!(
            p.resolve_name(&acc("acc_us_02", Region::Us, false))
                .unwrap(),
            "island"
        );
        assert_eq!(
            p.resolve_name(&acc("other", Region::Us, false)).unwrap(),
            "fast"
        );
        assert_eq!(
            p.resolve_name(&acc("x", Region::Jp, false)).unwrap(),
            "standard"
        );
    }

    #[test]
    fn same_specificity_different_profiles_is_ambiguous() {
        let p = presets(vec![id_sel("acc_*", "fast"), id_sel("acc_us*", "island")]);
        let e = p
            .resolve_name(&acc("acc_us_01", Region::Us, false))
            .unwrap_err();
        assert!(matches!(e, ProfileError::Ambiguous { .. }), "{e}");
    }

    #[test]
    fn same_specificity_same_profile_is_fine() {
        let p = presets(vec![id_sel("acc_*", "fast"), id_sel("acc_us*", "fast")]);
        assert_eq!(
            p.resolve_name(&acc("acc_us_01", Region::Us, false))
                .unwrap(),
            "fast"
        );
    }

    #[test]
    fn unknown_profiles_rejected() {
        let mut p = presets(vec![id_sel("a", "ghost")]);
        assert!(matches!(p.validate(), Err(ProfileError::UnknownProfile(n)) if n == "ghost"));
        p.assign.clear();
        p.default = "ghost".into();
        assert!(matches!(p.validate(), Err(ProfileError::UnknownProfile(_))));
    }

    #[test]
    fn selector_needs_exactly_one_field() {
        let both = Assign {
            selector: Selector {
                id: Some("a".into()),
                region: Some(Region::Us),
            },
            profile: "fast".into(),
        };
        let none = Assign {
            selector: Selector {
                id: None,
                region: None,
            },
            profile: "fast".into(),
        };
        assert!(matches!(
            presets(vec![both]).validate(),
            Err(ProfileError::BadSelector(_))
        ));
        assert!(matches!(
            presets(vec![none]).validate(),
            Err(ProfileError::BadSelector(_))
        ));
    }

    #[test]
    fn glob_rules() {
        assert!(glob_match("acc_uk_*", "acc_uk_01"));
        assert!(!glob_match("acc_uk_*", "acc_us_01"));
        assert!(glob_match("acc_uk_01", "acc_uk_01"));
        assert!(!glob_match("acc_uk_01", "acc_uk_011"));
        let bad = presets(vec![id_sel("*", "fast")]);
        assert!(
            matches!(bad.validate(), Err(ProfileError::BadSelector(_))),
            "lone * is not allowed"
        );
        let mid = presets(vec![id_sel("a*b", "fast")]);
        assert!(
            matches!(mid.validate(), Err(ProfileError::BadSelector(_))),
            "only a trailing * is allowed"
        );
    }

    #[test]
    fn profile_value_ranges() {
        let bad = |f: fn(&mut Profile)| {
            let mut p = presets(vec![]);
            f(p.profiles.get_mut("fast").unwrap());
            p.validate().unwrap_err()
        };
        assert!(matches!(
            bad(|p| p.canary_pct = 0),
            ProfileError::BadValue { .. }
        ));
        assert!(matches!(
            bad(|p| p.canary_pct = 51),
            ProfileError::BadValue { .. }
        ));
        assert!(matches!(
            bad(|p| p.blast_threshold_pct = 0),
            ProfileError::BadValue { .. }
        ));
        assert!(matches!(
            bad(|p| p.blast_threshold_pct = 101),
            ProfileError::BadValue { .. }
        ));
        assert!(matches!(
            bad(|p| p.concurrency_base = 0),
            ProfileError::BadValue { .. }
        ));
        assert!(matches!(
            bad(|p| p.probation_stages = vec![]),
            ProfileError::BadValue { .. }
        ));
        assert!(matches!(
            bad(|p| p.probation_stages = vec![50, 25, 100]),
            ProfileError::BadValue { .. }
        ));
        assert!(matches!(
            bad(|p| p.probation_stages = vec![25, 50]),
            ProfileError::BadValue { .. }
        ));
        assert_eq!(presets(vec![]).validate(), Ok(()));
    }

    #[test]
    fn f4_locked_account_never_gets_a_prewarm_profile() {
        let p = presets(vec![id_sel("acc_uk_*", "fast")]);
        let uk = acc("acc_uk_01", Region::Uk, true);
        assert!(matches!(
            p.resolve_all(std::slice::from_ref(&uk)),
            Err(ProfileError::LockedWithPrewarm { .. })
        ));
        let ok = presets(vec![id_sel("acc_uk_*", "island")]);
        let r = ok.resolve_all(std::slice::from_ref(&uk)).unwrap();
        assert_eq!(r[0].1, "island");
    }

    #[test]
    fn resolve_all_covers_every_account_in_order() {
        let p = presets(vec![region_sel(Region::Sg, "fast")]);
        let accs = [acc("a", Region::Us, false), acc("b", Region::Sg, false)];
        let r = p.resolve_all(&accs).unwrap();
        assert_eq!(
            r.iter()
                .map(|(a, n, _)| (a.0.as_str(), *n))
                .collect::<Vec<_>>(),
            vec![("a", "standard"), ("b", "fast")]
        );
    }
}
