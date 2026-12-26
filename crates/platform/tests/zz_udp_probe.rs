#![cfg(windows)]
use ipplane_domain::quarantine::BypassSet;
use ipplane_platform::win::wfp::*;
use std::net::{TcpStream, UdpSocket};
use std::time::Duration;

fn show(label: &str) {
    let e = |r: std::io::Result<usize>| r.map_err(|e| e.raw_os_error());
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    let c = s.connect("203.0.113.9:443").map_err(|e| e.raw_os_error());
    let a = e(s.send(b"x"));
    std::thread::sleep(Duration::from_millis(200));
    let b = e(s.send(b"y"));
    let u = UdpSocket::bind("0.0.0.0:0").unwrap();
    let t1 = e(u.send_to(b"x", "203.0.113.9:443"));
    std::thread::sleep(Duration::from_millis(200));
    let t2 = e(u.send_to(b"x", "203.0.113.9:443"));
    // a real answer: DNS query to a public resolver
    let d = UdpSocket::bind("0.0.0.0:0").unwrap();
    d.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let ds = e(d.send_to(q, "1.1.1.1:53"));
    let dr = e(d.recv(&mut [0u8; 512]));
    let tcp = TcpStream::connect_timeout(&"1.1.1.1:443".parse().unwrap(), Duration::from_secs(2))
        .map(|_| ()).map_err(|e| e.raw_os_error());
    println!("PROBE {label}: connect={c:?} send={a:?} again={b:?} sendto={t1:?} again={t2:?} dns={ds:?}/{dr:?} tcp={tcp:?}");
}

#[test]
fn probe() {
    let bypass = BypassSet::from_policy(&["100.64.0.0/10".into()], &[9000], &[1935]).unwrap();
    let me = std::env::current_exe().unwrap().display().to_string();
    println!("PROBE exe {me}");
    show("open");
    let full = fleet_specs(&bypass, &[me.clone()], &[]);
    let run = |label: &str, f: &dyn Fn(&mut Vec<WfpFilterSpec>)| {
        let mut s = full.clone();
        f(&mut s);
        let e = WfpEngine::open_dynamic().unwrap();
        match e.replace(&s) {
            Ok(_) => show(label),
            Err(x) => println!("PROBE {label}: {x}"),
        }
    };
    let block = |s: &WfpFilterSpec| s.action == WfpAction::Block;
    run("guard", &|_| ());
    run("blocks only", &|s| s.retain(block));
    run("any proto v4", &|s| {
        for x in s.iter_mut() {
            if block(x) { x.matcher = WfpMatch::OffLoopback { proto: None }; }
        }
    });
    run("app + udp port 443/53 no flags", &|s| {
        s.retain(block);
        for x in s.iter_mut() {
            x.matcher = WfpMatch::ProtoPort { proto: 17, port: 53, side: PortSide::Remote };
        }
    });
    run("no app, lane 1.1.1.1:53", &|s| {
        s.retain(|x| block(x) && matches!(x.layer, WfpLayer::AuthConnectV4 | WfpLayer::AuthRecvAcceptV4));
        for x in s.iter_mut() {
            x.apps.clear();
            x.matcher = WfpMatch::LaneV4 { addr: 0x0101_0101, port: 53 };
        }
    });
}
