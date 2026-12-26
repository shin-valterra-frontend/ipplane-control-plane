//! "Gạt ON là chạy": everything that happens between the switch and a running fleet, with no
//! question asked. Harvest proxies when the live pool is short, match them to the accounts that
//! have no usable IP (backup + audit as always), and report what is left over. The caller then
//! builds the plan in partial mode (accounts without a lane become EXCLUDED), starts the engine
//! (WFP + local gateways) and flips the switch.
//!
//! Real accounts only ever receive `paid` / manual proxies; `public` ones go to lab accounts
//! (sample, lab mode) only. F4 / locked-region accounts are never re-matched.

use std::path::Path;

use ipplane_domain::accounts_loader::{load_accounts, Account};
use ipplane_domain::proxy_pool::{account_ip, MatchAction};

use crate::harvest::{harvest, live_by_region, load_sources, HarvestReport, Options};
use crate::pool_ops::{apply, load_health, plan};

/// What preparing for ON did.
#[derive(Debug, Default)]
pub struct PrepReport {
    pub harvested: Option<HarvestReport>,
    /// Accounts that got a proxy now.
    pub assigned: Vec<String>,
    /// Accounts that still have none (they will be EXCLUDED).
    pub unmatched: Vec<String>,
    /// Plain-language notes for the status line (never a modal).
    pub notes: Vec<String>,
}

/// `prepare` with the real world plugged in: offline GeoIP from the root, real HTTP fetch and
/// a real SOCKS5/HTTP handshake check. `progress` receives short Vietnamese status lines.
///
/// # Errors
/// As [`prepare`].
pub fn prepare_real(
    root: &Path,
    accounts_file: &Path,
    lab: bool,
    rematch: bool,
    progress: &dyn Fn(&str),
) -> Result<PrepReport, String> {
    let db = crate::geo::GeoDb::load_from_root(root);
    let geo = crate::harvest::region_lookup(&db);
    let check = |e: &ipplane_domain::proxy_pool::ProxyEntry| {
        crate::harvest::check_proxy(e, std::time::Duration::from_secs(4))
    };
    let o = Options {
        geo: &geo,
        fetch: &crate::harvest::fetch_text,
        check: &check,
        allow_private: false,
        max_public: 60,
        max_check: 120,
        progress,
    };
    prepare(root, accounts_file, lab, rematch, &o)
}

/// Regions that lack live proxies: `(region, needed, live)`.
fn deficits(root: &Path, accounts: &[Account], lab: bool) -> Vec<(String, usize, usize)> {
    let live = live_by_region(root);
    let mut need: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for a in accounts {
        let lab_acc = a.sample;
        if (lab_acc && !lab) || a.locked_region || a.exclude {
            continue;
        }
        if lab_acc || account_ip(a).is_none() {
            *need.entry(a.region.code().to_owned()).or_default() += 1;
        }
    }
    need.into_iter()
        .filter_map(|(r, n)| {
            let have = live
                .get(&r)
                .map_or(0, |c| if lab { c.1 + c.0 } else { c.0 });
            (have < n).then_some((r, n, have))
        })
        .collect()
}

/// Harvest if short, match, apply. `rematch` also replaces sticky proxies that died (self-heal).
///
/// # Errors
/// A message when the accounts file, manifest or a write fails; an empty pool is not an error.
pub fn prepare(
    root: &Path,
    accounts_file: &Path,
    lab: bool,
    rematch: bool,
    o: &Options,
) -> Result<PrepReport, String> {
    let mut rep = PrepReport::default();
    let accounts =
        load_accounts(accounts_file).map_err(|e| format!("{}: {e}", accounts_file.display()))?;
    let mut src = load_sources(root);
    src.public = src.public && lab; // free public proxies are lab-only
    let short = deficits(root, &accounts, lab);
    let dead_sticky = rematch && !crate::pool_ops::load_sticky(root).is_empty();
    if !short.is_empty() || dead_sticky {
        if src.paid.is_empty() && !src.public {
            rep.notes
                .push("Chưa có nguồn proxy: nhập Subscription URL ở Nâng cao.".into());
        } else {
            rep.harvested = Some(harvest(root, &src, o)?);
        }
    }
    let alive = load_health(root);
    let (_, proxies, lines) = plan(root, accounts_file, &alive, lab)?;
    let todo = lines.iter().any(|l| match &l.row.action {
        MatchAction::Assign { .. } => true,
        MatchAction::NeedsConfirm { .. } => rematch,
        _ => false,
    });
    if todo {
        (o.progress)("Đang ghép proxy vào tài khoản…");
        let ap = apply(root, accounts_file, &lines, &proxies, rematch)?;
        rep.assigned = ap.changed;
    }
    rep.unmatched = lines
        .iter()
        .filter(|l| l.row.action == MatchAction::NoProxy)
        .map(|l| l.row.account.clone())
        .collect();
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    use ipplane_domain::accounts_loader::AccountId;
    use ipplane_domain::clock::ManualClock;
    use ipplane_domain::killswitch::LaneBlock;
    use ipplane_domain::quarantine::BypassSet;

    use super::*;
    use crate::cli::load_fleet_config_from;
    use crate::fleet::{Fleet, FleetBackend, FleetPlan, PlanState};
    use crate::harvest::{check_proxy, Sources};
    use crate::local_proxy::tests_support::upstream_socks;

    #[derive(Clone, Default)]
    struct Fake {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl FleetBackend for Fake {
        fn install_bypass(&mut self, _b: &BypassSet) -> Result<(), String> {
            self.events.lock().unwrap().push("bypass".into());
            Ok(())
        }
        fn kill_lane(&mut self, b: &LaneBlock) -> Result<(), String> {
            self.events
                .lock()
                .unwrap()
                .push(format!("kill:{}", b.account.0));
            Ok(())
        }
        fn release_lane(&mut self, a: &AccountId) -> Result<(), String> {
            self.events.lock().unwrap().push(format!("release:{}", a.0));
            Ok(())
        }
        fn remove_all(&mut self) -> Result<(), String> {
            self.events.lock().unwrap().push("remove_all".into());
            Ok(())
        }
    }

    const POLICY: &str = include_str!("../../../policy.toml");
    const PRESETS: &str = include_str!("../../../presets.toml");

    fn root_with(accounts: &str) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("docs")).unwrap();
        std::fs::write(d.path().join("policy.toml"), POLICY).unwrap();
        std::fs::write(d.path().join("presets.toml"), PRESETS).unwrap();
        std::fs::write(d.path().join("docs/accounts.yaml"), accounts).unwrap();
        d
    }

    /// The whole "open the app, flip ON" path with no question asked: harvest a paid list, match
    /// by region, start the engine in partial mode with the WFP backend (fake) and the local
    /// gateways, and push real bytes through a local port to the account's proxy.
    #[test]
    fn flip_on_harvests_matches_starts_wfp_and_local_ports_with_no_modal_and_no_manual_step() {
        let _ports = crate::local_proxy::tests_support::gateway_ports();
        let (p_us, log_us) = upstream_socks();
        let (p_ca, _log_ca) = upstream_socks();
        let accounts = "accounts:\n  - {id: us1, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h1.example:1080\"}\n  - {id: ca1, region: Ca, locked_region: false, asn: 2, proxy_url: \"socks5://h2.example:1080\"}\n  - {id: sg1, region: Sg, locked_region: false, asn: 3, proxy_url: \"socks5://h3.example:1080\"}\n  - {id: acc_uk_01, region: Uk, locked_region: true, asn: 5089, proxy_url: \"socks5://203.0.113.77:1080\"}\n  - {id: acc_us_demo, region: Us, locked_region: false, asn: 4, proxy_url: \"socks5://residential-us.example:1080\", sample: true}\n";
        let d = root_with(accounts);
        let root = d.path();
        let file = root.join("docs/accounts.yaml");
        // the operator saved one paid subscription once; here it returns a US and a CA proxy
        crate::harvest::save_sources(
            root,
            &Sources {
                paid: vec!["https://sub.example/list?token=T".into()],
                public: true,
                scheme: "socks5".into(),
            },
        )
        .unwrap();
        let feed = format!("US 127.0.0.1:{p_us}\nCA 127.0.0.1:{p_ca}\n");
        let steps = Mutex::new(Vec::<String>::new());
        let o = Options {
            geo: &|_| None,
            fetch: &|u| {
                if u.contains("sub.example") {
                    Ok(feed.clone())
                } else {
                    panic!("production mode must not touch the public feeds: {u}")
                }
            },
            check: &|e| check_proxy(e, std::time::Duration::from_secs(3)),
            allow_private: true,
            max_public: 50,
            max_check: 100,
            progress: &|m| steps.lock().unwrap().push(m.to_owned()),
        };
        let before = std::fs::read_to_string(&file).unwrap();

        // 1. prepare (harvest -> match)
        let rep = prepare(root, &file, false, false, &o).unwrap();
        assert_eq!(
            rep.harvested.as_ref().unwrap().alive,
            2,
            "both proxies passed the real handshake"
        );
        let mut got = rep.assigned.clone();
        got.sort();
        assert_eq!(got, ["ca1", "us1"]);
        assert_eq!(
            rep.unmatched,
            ["sg1"],
            "no SG proxy: it will be EXCLUDED, not a stop"
        );
        assert!(
            !rep.assigned.contains(&"acc_uk_01".to_owned()),
            "the F4 island is never re-matched"
        );
        assert!(
            !rep.assigned.contains(&"acc_us_demo".to_owned()),
            "lab accounts stay out of production"
        );
        assert!(root.join("docs/accounts.yaml.bak").exists());
        assert_eq!(
            std::fs::read_to_string(root.join("docs/accounts.yaml.bak")).unwrap(),
            before
        );
        assert!(root.join("logs/match-audit.jsonl").exists());
        assert!(steps.lock().unwrap().iter().any(|s| s.contains("kiểm tra")));

        // 2. partial plan: sg1 EXCLUDED, demo SAMPLE, the rest ACTIVE
        let cfg = load_fleet_config_from(root, None, &|_, _| None).unwrap();
        let mut plan = FleetPlan::build(&cfg).unwrap();
        assert_eq!(plan.exclude_unsafe(), 1);
        let st = |id: &str| {
            plan.entries
                .iter()
                .find(|e| e.id.0 == id)
                .unwrap()
                .state
                .clone()
        };
        assert_eq!(st("us1"), PlanState::Active);
        assert_eq!(st("ca1"), PlanState::Active);
        assert_eq!(st("acc_uk_01"), PlanState::Active);
        assert!(matches!(st("sg1"), PlanState::Excluded(_)));
        assert_eq!(st("acc_us_demo"), PlanState::Sample);
        assert!(
            plan.issues().is_empty(),
            "nothing left to ask the user about"
        );

        // 3. engine: WFP backend + local gateways
        let fake = Fake::default();
        let mut fleet =
            Fleet::start(plan, fake.clone(), Arc::new(ManualClock::new(1)), None).unwrap();
        fleet.attach_gateway(root);
        assert!(
            fake.events.lock().unwrap().contains(&"bypass".to_owned()),
            "WFP bypass (control/Tailscale PERMITs) is installed"
        );
        let ports = fleet.local_ports();
        let mut ids: Vec<&str> = ports.keys().map(String::as_str).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["acc_uk_01", "ca1", "us1"]);
        assert!(!ports.contains_key("sg1") && !ports.contains_key("acc_us_demo"));

        // 4. real bytes through us1's local port reach the account's proxy
        let mut c = std::net::TcpStream::connect(("127.0.0.1", ports["us1"])).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        c.write_all(&[5, 1, 0]).unwrap();
        let mut r = [0u8; 2];
        c.read_exact(&mut r).unwrap();
        let mut req = vec![5, 1, 0, 3, 12];
        req.extend_from_slice(b"example.test");
        req.extend_from_slice(&443u16.to_be_bytes());
        c.write_all(&req).unwrap();
        let mut rep10 = [0u8; 10];
        c.read_exact(&mut rep10).unwrap();
        assert_eq!(rep10[1], 0, "the local port connected through the proxy");
        c.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
        assert!(
            log_us
                .lock()
                .unwrap()
                .iter()
                .any(|l| l == "connect example.test:443"),
            "{:?}",
            log_us.lock().unwrap()
        );

        // 5. off: ports closed, every rule removed
        fleet.shutdown().unwrap();
        assert_eq!(
            fake.events.lock().unwrap().last().map(String::as_str),
            Some("remove_all")
        );
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert!(std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], ports["us1"])),
            std::time::Duration::from_millis(300)
        )
        .is_err());
    }

    #[test]
    fn lab_mode_uses_public_feeds_only_for_sample_accounts_and_production_never_fetches_them() {
        let (p, _) = upstream_socks();
        let accounts = "accounts:\n  - {id: real_us, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h.example:1080\"}\n  - {id: demo_us, region: Us, locked_region: false, asn: 2, proxy_url: \"socks5://residential-us.example:1080\", sample: true}\n";
        let d = root_with(accounts);
        let file = d.path().join("docs/accounts.yaml");
        let fetched = Mutex::new(Vec::<String>::new());
        let o = Options {
            geo: &|_| None,
            fetch: &|u| {
                fetched.lock().unwrap().push(u.to_owned());
                Ok(format!("US 127.0.0.1:{p}\n"))
            },
            check: &|e| check_proxy(e, std::time::Duration::from_secs(3)),
            allow_private: true,
            max_public: 10,
            max_check: 10,
            progress: &|_| {},
        };
        // production: no paid source configured, so nothing is fetched and the account waits
        let r = prepare(d.path(), &file, false, false, &o).unwrap();
        assert!(
            fetched.lock().unwrap().is_empty(),
            "public feeds are never touched in production"
        );
        assert_eq!(r.unmatched, ["real_us"]);
        assert!(r.notes.iter().any(|n| n.contains("Subscription")));
        // lab: the public feeds are fetched and the proxy goes to the lab account only
        let r = prepare(d.path(), &file, true, false, &o).unwrap();
        assert!(!fetched.lock().unwrap().is_empty());
        assert_eq!(r.assigned, ["demo_us"]);
        assert_eq!(
            r.unmatched,
            ["real_us"],
            "a real account never receives a public proxy"
        );
    }
}
