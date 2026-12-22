//! Fleet on the real WFP backend, end to end on loopback. Runs only on Windows with
//! `IPPLANE_WFP_SMOKE=1` and Administrator rights (CI's throwaway runner); otherwise returns early.

#[cfg(windows)]
mod smoke {
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    use ipplane_control_plane::fleet::{Fleet, FleetConfig, FleetPlan, WfpFleetBackend};
    use ipplane_control_plane::policy_loader::{parse_policy, parse_presets};
    use ipplane_domain::accounts_loader::{parse_accounts, AccountId};
    use ipplane_domain::clock::{ManualClock, SystemClock};
    use ipplane_domain::error::{NetFailKind, Signal};
    use ipplane_domain::probation::CheckResult;
    use ipplane_domain::session_state::SessionState;

    #[test]
    fn netfail_blocks_one_lane_probation_releases_it() {
        if std::env::var("IPPLANE_WFP_SMOKE").as_deref() != Ok("1") {
            eprintln!("fleet_wfp_smoke: skipped (set IPPLANE_WFP_SMOKE=1 as Administrator)");
            return;
        }
        let lane_a = TcpListener::bind("127.0.0.1:0").unwrap();
        let lane_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let (pa, pb) = (
            lane_a.local_addr().unwrap().port(),
            lane_b.local_addr().unwrap().port(),
        );
        let can = |p: u16| {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], p));
            TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok()
        };
        let yaml = format!(
            "accounts:\n  - {{id: acc_a, region: Us, locked_region: false, asn: 100, proxy_url: \"socks5://127.0.0.1:{pa}\"}}\n  - {{id: acc_b, region: Ca, locked_region: false, asn: 200, proxy_url: \"socks5://127.0.0.1:{pb}\"}}\n"
        );
        let policy = include_str!("../../../policy.toml");
        let presets = include_str!("../../../presets.toml");
        let cfg = FleetConfig {
            accounts: parse_accounts(&yaml).unwrap(),
            presets: parse_presets(presets).unwrap(),
            policy: parse_policy(policy).unwrap(),
            resolved: Default::default(),
        };
        let plan = FleetPlan::build(&cfg).unwrap();
        assert!(plan.issues().is_empty(), "{:?}", plan.issues());

        let backend = WfpFleetBackend::new(Arc::new(SystemClock), 30_000).unwrap();
        let clock = ManualClock::new(1_000_000);
        let mut fleet = Fleet::start(plan, backend, Arc::new(clock.clone()), None).unwrap();
        let a = AccountId("acc_a".into());
        assert!(can(pa) && can(pb));

        fleet
            .on_signal(
                &a,
                &Signal::NetFail {
                    kind: NetFailKind::Timeout,
                },
            )
            .unwrap();
        assert!(!can(pa), "acc_a's lane must be blocked");
        assert!(can(pb), "acc_b's lane must stay open");

        for _ in 0..40 {
            if fleet
                .status()
                .iter()
                .all(|r| r.state == SessionState::Active)
            {
                break;
            }
            clock.advance(30_000);
            fleet.on_check(&a, CheckResult::Clean).unwrap();
        }
        assert!(can(pa), "probation passed: the lane is released");
        fleet.shutdown().unwrap();
        assert!(can(pa) && can(pb));
    }
}
