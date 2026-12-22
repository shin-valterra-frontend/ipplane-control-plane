//! Real pf smoke test. Runs only on macOS with `IPPLANE_PF_SMOKE=1` and root (a throwaway CI
//! runner); otherwise it returns early. Uses a private anchor and only blocks a documentation-range
//! address, so it cannot cut connectivity; it flushes the anchor afterwards.

#[cfg(target_os = "macos")]
mod smoke {
    use ipplane_domain::accounts_loader::AccountId;
    use ipplane_domain::killswitch::{KillPlan, LaneBlock};
    use ipplane_domain::quarantine::BypassSet;
    use ipplane_platform::pf::{PfEngine, SysRunner};
    use ipplane_platform::win::wfp::{filter_specs, kill_specs};

    const ANCHOR: &str = "com.apple/ipplane-smoke";

    fn enabled() -> bool {
        let on = std::env::var("IPPLANE_PF_SMOKE").as_deref() == Ok("1");
        if !on {
            eprintln!("pf_smoke: skipped (set IPPLANE_PF_SMOKE=1 and run as root to run)");
        }
        on
    }

    fn bypass() -> BypassSet {
        BypassSet::from_policy(
            &[
                "100.64.0.0/10".into(),
                "fd7a:115c:a1e0::/48".into(),
                "192.168.0.0/16".into(),
            ],
            &[9000],
            &[1935],
        )
        .unwrap()
    }

    #[test]
    fn pf_accepts_our_rules_lists_them_and_flushes_clean() {
        if !enabled() {
            return;
        }
        let engine = PfEngine::new(SysRunner, ANCHOR);
        engine
            .install(&filter_specs(&bypass()))
            .expect("load permit-only ruleset");
        let plan = KillPlan {
            blocks: vec![LaneBlock {
                account: AccountId("smoke".into()),
                ip: "203.0.113.9".parse().unwrap(),
                port: 1080,
                weight: 4,
                locked: false,
            }],
            ttl_ms: 30_000,
        };
        engine
            .replace(&kill_specs(&bypass(), &plan))
            .expect("load lane block");
        let rules = engine.list().unwrap().join("\n");
        assert!(rules.contains("100.64.0.0/10"), "bypass listed:\n{rules}");
        assert!(rules.contains("203.0.113.9"), "lane block listed:\n{rules}");
        assert!(rules.contains("1080"), "lane port listed:\n{rules}");
        engine
            .replace(&filter_specs(&bypass()))
            .expect("release lane");
        assert!(!engine.list().unwrap().join("\n").contains("203.0.113.9"));
        let n = engine.remove_all().expect("flush");
        assert!(n > 0);
        assert!(
            engine.list().unwrap().is_empty(),
            "anchor is empty after flush"
        );
    }
}
