//! F4: `locked_region = true` (UK island) can never be flipped, prewarmed or demoted.

use ipplane_domain::accounts_loader::{parse_accounts, Account, AccountId, Asn, Region};
use ipplane_domain::error::FlipError;
use ipplane_domain::error::{NetFailKind, Signal};
use ipplane_domain::lease::{
    ensure_demotable, ensure_flip_allowed, ensure_flippable, ensure_prewarmable,
};
use ipplane_domain::session_state::{next_state_for, SessionState};
use proptest::prelude::*;

fn accounts() -> Vec<Account> {
    parse_accounts(include_str!("../../../docs/accounts.yaml")).unwrap()
}

fn acc(id: &str, region: Region, locked: bool, asn: u32) -> Account {
    Account {
        id: AccountId(id.into()),
        region,
        locked_region: locked,
        asn: Asn(asn),
        proxy_url: "socks5://x:1".into(),
        note: None,
        group: None,
        resolved_ip: None,
        pool: None,
        sample: false,
        exclude: false,
    }
}

#[test]
fn uk_from_yaml_is_immutable() {
    let uk = accounts()
        .into_iter()
        .find(|a| a.id.0 == "acc_uk_01")
        .unwrap();
    assert_eq!(ensure_flippable(&uk), Err(FlipError::ImmutableIsland));
}

#[test]
fn uk_flip_to_any_rejected() {
    let all = accounts();
    let uk = &all[0];
    let other_uk = acc("acc_uk_02", Region::Uk, false, 9999);
    assert_eq!(
        ensure_flip_allowed(uk, &other_uk),
        Err(FlipError::ImmutableIsland)
    );
    for to in &all[1..] {
        assert_eq!(ensure_flip_allowed(uk, to), Err(FlipError::ImmutableIsland));
    }
}

#[test]
fn uk_prewarm_and_demote_rejected() {
    let uk = &accounts()[0];
    assert_eq!(ensure_prewarmable(uk), Err(FlipError::ImmutableIsland));
    assert_eq!(ensure_demotable(uk), Err(FlipError::ImmutableIsland));
}

#[test]
fn unlocked_same_region_diff_asn_ok() {
    let a = acc("a", Region::Us, false, 7922);
    let b = acc("b", Region::Us, false, 7018);
    assert_eq!(ensure_flip_allowed(&a, &b), Ok(()));
    assert_eq!(ensure_flippable(&a), Ok(()));
}

#[test]
fn cross_region_rejected() {
    let a = acc("a", Region::Us, false, 7922);
    let b = acc("b", Region::Ca, false, 577);
    assert_eq!(ensure_flip_allowed(&a, &b), Err(FlipError::CrossRegion));
}

#[test]
fn same_asn_rejected() {
    let a = acc("a", Region::Sg, false, 4660);
    let b = acc("b", Region::Sg, false, 4660);
    assert_eq!(ensure_flip_allowed(&a, &b), Err(FlipError::SameAsn));
}

#[test]
fn uk_netfail_never_failover() {
    let uk = &accounts()[0];
    let s = Signal::NetFail {
        kind: NetFailKind::Unreachable,
    };
    assert_eq!(
        next_state_for(uk, SessionState::Active, &s),
        SessionState::Quarantined
    );
    let us = &accounts()[1];
    assert_eq!(
        next_state_for(us, SessionState::Active, &s),
        SessionState::Failover
    );
}

proptest! {
    #[test]
    fn locked_always_rejected(asn in any::<u32>(), r in 0usize..6, to_asn in any::<u32>()) {
        let regions = [Region::Uk, Region::Us, Region::Ca, Region::Sg, Region::Jp, Region::Kr];
        let a = acc("x", regions[r], true, asn);
        let b = acc("y", regions[r], false, to_asn);
        prop_assert_eq!(ensure_flippable(&a), Err(FlipError::ImmutableIsland));
        prop_assert_eq!(ensure_flip_allowed(&a, &b), Err(FlipError::ImmutableIsland));
        prop_assert_eq!(ensure_prewarmable(&a), Err(FlipError::ImmutableIsland));
    }
}
