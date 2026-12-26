//! Real WFP smoke test. Runs only on Windows with `IPPLANE_WFP_SMOKE=1` and Administrator rights
//! (CI's throwaway Windows runner); otherwise it returns early. Installs only PERMIT filters in a
//! dynamic session, so it cannot cut connectivity and leaves nothing behind.

#[cfg(windows)]
mod smoke {
    use ipplane_domain::quarantine::BypassSet;
    use ipplane_domain::snapshot::{Snapshot, SnapshotStore};
    use ipplane_platform::win::filters::plan_bypass_filters;
    use ipplane_platform::win::wfp::{filter_specs, WfpBackend, WfpEngine};
    use ipplane_platform::PlatformBackend;

    /// WFP filters are machine-wide, so the smoke tests must not overlap.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn enabled() -> bool {
        let on = std::env::var("IPPLANE_WFP_SMOKE").as_deref() == Ok("1");
        if !on {
            eprintln!("wfp_smoke: skipped (set IPPLANE_WFP_SMOKE=1 as Administrator to run)");
        }
        on
    }

    fn bypass() -> BypassSet {
        BypassSet::from_policy(
            &[
                "100.64.0.0/10".into(),
                "192.168.0.0/16".into(),
                "10.0.0.0/8".into(),
            ],
            &[9000],
            &[1935],
        )
        .unwrap()
    }

    #[test]
    fn dynamic_session_installs_then_auto_removes() {
        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let specs = filter_specs(&bypass());
        {
            let engine =
                WfpEngine::open_dynamic().expect("open dynamic WFP session (run elevated)");
            let ids = engine.install(&specs).expect("install PERMIT filters");
            assert_eq!(ids.len(), specs.len());
            assert_eq!(engine.list_ipplane_filters().unwrap().len(), specs.len());
        } // session closes here: Windows deletes every object it created
        let after = WfpEngine::open_dynamic().unwrap();
        assert!(
            after.list_ipplane_filters().unwrap().is_empty(),
            "dynamic filters must vanish on close"
        );
    }

    #[test]
    fn backend_enumerates_and_verifies_clean() {
        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let backend = WfpBackend::new(WfpEngine::open_dynamic().unwrap());
        backend.install(&filter_specs(&bypass())).unwrap();
        let mut expected = plan_bypass_filters(&bypass());
        expected.sort_by(|a, b| a.tag.cmp(&b.tag));
        assert_eq!(backend.enumerate_tagged("ipplane-").unwrap(), expected);
        assert_eq!(backend.enumerate_tagged("ipplane-media-").unwrap().len(), 2);
        let baseline = SnapshotStore.compute_hash(&Snapshot {
            version: 0,
            hash: [0; 32],
            rules: expected,
        });
        assert!(backend.verify_clean(baseline).unwrap());
    }

    #[test]
    fn emergency_cleanup_removes_everything() {
        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let engine = WfpEngine::open_dynamic().unwrap();
        let specs = filter_specs(&bypass());
        engine.install(&specs).unwrap();
        assert_eq!(engine.remove_all_ipplane().unwrap(), specs.len());
        assert!(engine.list_ipplane_filters().unwrap().is_empty());
    }

    #[test]
    fn replace_recovers_after_an_external_cleanup_removed_the_sublayer() {
        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let engine = WfpEngine::open_dynamic().unwrap();
        let specs = filter_specs(&bypass());
        engine.replace(&specs).unwrap();
        // `ipplane cleanup --force` from another process deletes filters and sublayer
        let other = WfpEngine::open_static().unwrap();
        assert_eq!(other.remove_all_ipplane().unwrap(), specs.len());
        // the running engine's next swap must still work instead of SUBLAYER_NOT_FOUND
        engine
            .replace(&specs)
            .expect("replace after external cleanup");
        assert_eq!(engine.list_ipplane_filters().unwrap().len(), specs.len());
    }

    #[test]
    fn static_session_cannot_install() {
        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let engine = WfpEngine::open_static().unwrap();
        assert!(engine.install(&filter_specs(&bypass())).is_err());
        assert!(engine.list_ipplane_filters().unwrap().is_empty());
    }

    #[test]
    fn second_install_refused_while_sublayer_owned() {
        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let specs = filter_specs(&bypass());
        let first = WfpEngine::open_dynamic().unwrap();
        first.install(&specs).unwrap();
        assert!(
            first.install(&specs).is_err(),
            "same session must not install twice"
        );
        let second = WfpEngine::open_dynamic().unwrap();
        assert!(
            second.install(&specs).is_err(),
            "another session must not join the sublayer"
        );
        assert_eq!(first.list_ipplane_filters().unwrap().len(), specs.len());
    }

    /// Real traffic: a BLOCK on a loopback port stops connections, a higher-weight PERMIT in the
    /// same sublayer lets them through, and closing the dynamic session restores everything.
    #[test]
    fn real_traffic_follows_permit_over_block() {
        use ipplane_platform::win::wfp::{PortSide, WfpAction, WfpFilterSpec, WfpLayer, WfpMatch};
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;

        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let can_connect = || TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok();

        let block = WfpFilterSpec {
            name: "ipplane-acct-smoke-block".into(),
            layer: WfpLayer::AuthConnectV4,
            matcher: WfpMatch::ProtoPort {
                proto: 6,
                port: addr.port(),
                side: PortSide::Remote,
            },
            weight: 8,
            action: WfpAction::Block,
            apps: Vec::new(),
        };
        let permit = WfpFilterSpec {
            name: "ipplane-ctl-smoke-permit".into(),
            layer: WfpLayer::AuthConnectV4,
            matcher: WfpMatch::RemoteV4 {
                addr: 0x7F00_0000,
                mask: 0xFF00_0000,
            },
            weight: 15,
            action: WfpAction::Permit,
            apps: Vec::new(),
        };

        assert!(can_connect(), "baseline loopback connect must work");
        {
            let engine = WfpEngine::open_dynamic().unwrap();
            let mut specs = filter_specs(&bypass());
            specs.push(block.clone());
            engine.install(&specs).unwrap();
            assert!(!can_connect(), "BLOCK must stop the loopback connection");
        }
        assert!(
            can_connect(),
            "closing the dynamic session must remove the BLOCK"
        );
        {
            let engine = WfpEngine::open_dynamic().unwrap();
            let mut specs = filter_specs(&bypass());
            specs.extend([permit, block]);
            engine.install(&specs).unwrap();
            assert!(
                can_connect(),
                "higher-weight PERMIT must win over BLOCK in the same sublayer"
            );
        }
        assert!(can_connect());
    }

    #[test]
    fn rails_refuse_a_bare_block_on_a_real_engine() {
        use ipplane_platform::win::wfp::{PortSide, WfpAction, WfpFilterSpec, WfpLayer, WfpMatch};
        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bare = WfpFilterSpec {
            name: "ipplane-acct-bare".into(),
            layer: WfpLayer::AuthConnectV4,
            matcher: WfpMatch::ProtoPort {
                proto: 6,
                port: 1,
                side: PortSide::Remote,
            },
            weight: 4,
            action: WfpAction::Block,
            apps: Vec::new(),
        };
        let engine = WfpEngine::open_dynamic().unwrap();
        assert!(
            engine.install(&[bare]).is_err(),
            "a BLOCK without bypass PERMITs must be refused"
        );
        assert!(engine.list_ipplane_filters().unwrap().is_empty());
    }

    /// Dead-man: heartbeats keep the block armed; once they stop it is removed on its own.
    #[test]
    fn dead_man_releases_block_when_heartbeats_stop() {
        use ipplane_domain::clock::SystemClock;
        use ipplane_platform::win::wfp::{
            PortSide, WfpAction, WfpFilterSpec, WfpKill, WfpLayer, WfpMatch,
        };
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::time::Duration;

        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let can_connect = || TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok();
        let mut specs = filter_specs(&bypass());
        specs.push(WfpFilterSpec {
            name: "ipplane-acct-deadman".into(),
            layer: WfpLayer::AuthConnectV4,
            matcher: WfpMatch::ProtoPort {
                proto: 6,
                port: addr.port(),
                side: PortSide::Remote,
            },
            weight: 4,
            action: WfpAction::Block,
            apps: Vec::new(),
        });

        let kill = WfpKill::arm(
            WfpEngine::open_dynamic().unwrap(),
            &specs,
            3_000,
            Arc::new(SystemClock),
        )
        .unwrap();
        assert!(!can_connect(), "armed kill switch must block");
        for _ in 0..5 {
            std::thread::sleep(Duration::from_secs(1));
            kill.heartbeat();
        }
        assert!(kill.is_armed(), "heartbeats keep it armed");
        assert!(!can_connect(), "still blocked while heartbeats arrive");
        std::thread::sleep(Duration::from_secs(5)); // no heartbeat: TTL 3s + watchdog slack
        assert!(!kill.is_armed(), "dead-man must disarm after the TTL");
        assert!(
            can_connect(),
            "the block must be gone after dead-man expiry"
        );
    }

    /// `replace` swaps the whole filter set atomically: block on, block off, block on again,
    /// without ever dropping the bypass in between.
    #[test]
    fn replace_swaps_blocks_atomically() {
        use ipplane_platform::win::wfp::{PortSide, WfpAction, WfpFilterSpec, WfpLayer, WfpMatch};
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;

        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let can_connect = || TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok();
        let block = WfpFilterSpec {
            name: "ipplane-acct-kill-replace".into(),
            layer: WfpLayer::AuthConnectV4,
            matcher: WfpMatch::ProtoPort {
                proto: 6,
                port: addr.port(),
                side: PortSide::Remote,
            },
            weight: 4,
            action: WfpAction::Block,
            apps: Vec::new(),
        };
        let bypass_only = filter_specs(&bypass());
        let mut with_block = bypass_only.clone();
        with_block.push(block);

        let engine = WfpEngine::open_dynamic().unwrap();
        engine.replace(&bypass_only).unwrap();
        assert!(can_connect());
        engine.replace(&with_block).unwrap();
        assert!(!can_connect(), "replace must install the block");
        assert_eq!(
            engine.list_ipplane_filters().unwrap().len(),
            with_block.len()
        );
        engine.replace(&bypass_only).unwrap();
        assert!(can_connect(), "replace must remove the old block");
        assert_eq!(
            engine.list_ipplane_filters().unwrap().len(),
            bypass_only.len(),
            "no duplicates"
        );
        engine.replace(&with_block).unwrap();
        assert!(!can_connect());
        drop(engine);
        assert!(
            can_connect(),
            "closing the dynamic session removes everything"
        );
    }

    /// Blocking and releasing several lanes: one call, the PERMITs keep their very filters, and
    /// a call that fails half way changes nothing.
    #[test]
    fn several_lanes_change_in_one_transaction_or_not_at_all() {
        use ipplane_domain::accounts_loader::AccountId;
        use ipplane_domain::killswitch::LaneBlock;
        use ipplane_platform::win::wfp::fleet_specs;
        use std::net::{SocketAddr, TcpListener, TcpStream};
        use std::time::Duration;

        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let doors: Vec<TcpListener> = (0..4)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addrs: Vec<SocketAddr> = doors.iter().map(|l| l.local_addr().unwrap()).collect();
        let open = || -> Vec<bool> {
            addrs
                .iter()
                .map(|a| TcpStream::connect_timeout(a, Duration::from_secs(2)).is_ok())
                .collect()
        };
        let lanes: Vec<LaneBlock> = addrs
            .iter()
            .enumerate()
            .map(|(i, a)| LaneBlock {
                account: AccountId(format!("smoke{i}")),
                ip: a.ip(),
                port: a.port(),
                weight: 4,
                locked: false,
            })
            .collect();
        // no loopback in this bypass, or its PERMIT would win over the lane BLOCKs
        let bypass = BypassSet::from_policy(
            &["100.64.0.0/10".into(), "fd7a:115c:a1e0::/48".into()],
            &[9000],
            &[1935],
        )
        .unwrap();
        let none = fleet_specs(&bypass, &[], &[]);
        let three = fleet_specs(&bypass, &[], &lanes[..3]);

        let engine = WfpEngine::open_dynamic().unwrap();
        let permits = engine.replace(&none).unwrap();
        assert_eq!(open(), [true; 4]);
        let ids = engine.replace(&three).unwrap();
        assert_eq!(open(), [false, false, false, true]);
        assert_eq!(ids[..permits.len()], permits, "no PERMIT was touched");

        // The last filter cannot be built (its program does not exist), after the release of the
        // three lanes and the block of the fourth were already written.
        let mut broken = fleet_specs(&bypass, &[], &lanes[3..]);
        let mut last = broken.last().unwrap().clone();
        last.apps = vec!["C:\\no\\such\\program.exe".into()];
        broken.push(last);
        assert!(engine.replace(&broken).is_err());
        assert_eq!(open(), [false, false, false, true], "nothing half done");
        assert_eq!(engine.list_ipplane_filters().unwrap().len(), three.len());

        assert_eq!(engine.replace(&none).unwrap(), permits, "released at once");
        assert_eq!(open(), [true; 4]);
    }

    #[test]
    fn replace_is_refused_on_static_sessions_and_foreign_sublayers() {
        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let specs = filter_specs(&bypass());
        assert!(WfpEngine::open_static().unwrap().replace(&specs).is_err());
        let owner = WfpEngine::open_dynamic().unwrap();
        owner.replace(&specs).unwrap();
        let other = WfpEngine::open_dynamic().unwrap();
        assert!(
            other.replace(&specs).is_err(),
            "another session owns the sublayer"
        );
    }

    /// The leak guard with real sockets; this test program plays the browser. Windows drops
    /// blocked UDP without telling the sender, so UDP is judged by whether an answer comes back
    /// (DNS from a public resolver), TCP by the "access denied" of a blocked connect.
    #[test]
    fn leak_guard_stops_udp_and_ipv6_of_one_program_but_not_its_lan_loopback_or_tcp() {
        use ipplane_platform::win::wfp::{fleet_specs, WfpAction, WfpMatch};
        use std::net::{TcpListener, TcpStream, UdpSocket};
        use std::time::Duration;

        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let udp_answers = || {
            let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
            let s = UdpSocket::bind("0.0.0.0:0").unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            (0..3)
                .any(|_| s.send_to(query, "1.1.1.1:53").is_ok() && s.recv(&mut [0u8; 512]).is_ok())
        };
        let tcp_denied = |to: &str| {
            TcpStream::connect_timeout(&to.parse().unwrap(), Duration::from_millis(700))
                .is_err_and(|e| e.raw_os_error() == Some(10013)) // WSAEACCES
        };
        let v6 = "[2001:db8::9]:443";
        let me = std::env::current_exe().unwrap().display().to_string();
        let bypass = |media_udp: u16| {
            let cidrs = ["100.64.0.0/10".into(), "fd7a:115c:a1e0::/48".into()];
            BypassSet::from_policy(&cidrs, &[media_udp], &[1935]).unwrap()
        };
        assert!(udp_answers(), "the runner has UDP before the guard");
        assert!(!tcp_denied(v6));

        let engine = WfpEngine::open_dynamic().unwrap();
        let other = std::env::var("ComSpec").unwrap();
        engine
            .replace(&fleet_specs(&bypass(9000), &[other], &[]))
            .unwrap();
        assert!(udp_answers(), "another program's guard is not ours");

        let specs = fleet_specs(&bypass(9000), std::slice::from_ref(&me), &[]);
        engine.replace(&specs).unwrap();
        assert_eq!(engine.list_ipplane_filters().unwrap().len(), specs.len());
        assert!(!udp_answers(), "UDP out: DNS, QUIC, WebRTC");
        assert!(!tcp_denied("203.0.113.9:443"), "TCP over IPv4 stays");
        if std::env::var("IPPLANE_SMOKE_IPV6").as_deref() == Ok("1") {
            assert!(tcp_denied(v6), "IPv6 out");
        } else {
            println!("IPv6 traffic NOT tested: no IPv6 address was set up");
        }
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let l = TcpListener::bind(host).unwrap();
            let to = l.local_addr().unwrap();
            assert!(
                TcpStream::connect_timeout(&to, Duration::from_secs(2)).is_ok(),
                "loopback {to}"
            );
            let (a, b) = (
                UdpSocket::bind(host).unwrap(),
                UdpSocket::bind(host).unwrap(),
            );
            b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            a.send_to(b"x", b.local_addr().unwrap()).unwrap();
            assert!(b.recv(&mut [0u8; 8]).is_ok(), "loopback UDP {to}");
        }

        // a media port is let through, browser or not
        engine
            .replace(&fleet_specs(&bypass(53), std::slice::from_ref(&me), &[]))
            .unwrap();
        assert!(udp_answers(), "media port");

        // The LAN and Tailscale PERMITs, made visible: with the same BLOCKs widened to TCP a
        // blocked address says "denied" and a permitted one does not.
        let mut wide = specs;
        for s in wide.iter_mut().filter(|s| s.action == WfpAction::Block) {
            s.matcher = WfpMatch::OffLoopback { proto: None };
        }
        engine.replace(&wide).unwrap();
        assert!(tcp_denied("203.0.113.9:443"), "the widened guard blocks");
        for open in [
            "100.100.1.1:443",
            "192.168.255.254:443",
            "172.16.9.9:443",
            "10.9.9.9:443",
            "169.254.9.9:443",
        ] {
            assert!(!tcp_denied(open), "Tailscale/LAN {open}");
        }

        drop(engine);
        assert!(udp_answers(), "nothing stays behind");
    }

    const RULE: &str = "ipplane-smoke-conflict";

    fn netsh(args: &[&str]) -> bool {
        std::process::Command::new("netsh")
            .args(["advfirewall", "firewall"])
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// Removes the firewall rule even when an assertion fails.
    struct RuleGuard;
    impl Drop for RuleGuard {
        fn drop(&mut self) {
            netsh(&["delete", "rule", &format!("name={RULE}")]);
        }
    }

    /// The conflict check against the real engine: our own PERMITs are read back and recognized,
    /// a Windows Firewall BLOCK on one protected (unused) address is a FAIL, and it clears again.
    #[test]
    fn conflict_check_reads_the_real_engine() {
        use ipplane_platform::win::conflict::{analyze, Verdict};
        if !enabled() {
            return;
        }
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let specs = filter_specs(&bypass());
        let reader = WfpEngine::open_static().unwrap();
        let check = || analyze(&reader.read_state().unwrap(), &specs);

        let before = check();
        println!("{}", before.render());
        assert!(before.render().contains("IppLane chưa chạy"));

        let engine = WfpEngine::open_dynamic().unwrap();
        engine.install(&specs).unwrap();
        let running = check();
        println!("{}", running.render());
        assert!(running.render().contains("sublayer IppLane có đủ PERMIT"));
        assert_eq!(running.verdict, before.verdict);

        let _rule = RuleGuard;
        assert!(netsh(&[
            "add",
            "rule",
            &format!("name={RULE}"),
            "dir=out",
            "action=block",
            "remoteip=192.168.255.254",
        ]));
        // the firewall service turns the rule into a WFP filter asynchronously
        let mut blocked = check();
        for _ in 0..50 {
            if blocked.verdict == Verdict::Fail {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            blocked = check();
        }
        println!("{}", blocked.render());
        assert_eq!(blocked.verdict, Verdict::Fail, "is Windows Firewall on?");
        assert!(blocked.render().contains(RULE));
    }
}
