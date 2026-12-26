//! Per-account local gateway: `127.0.0.1:<port>` accepts SOCKS5 (no auth) and HTTP CONNECT /
//! plain HTTP proxy requests and forwards them through that account's real upstream proxy,
//! doing the upstream authentication itself. The browser or app of the account is pointed at
//! the local port once and never needs the real proxy or its credentials.
//!
//! Fail-closed by construction: the only way out is the account's pinned upstream IP. When the
//! upstream is down the client gets an error; there is no direct fallback, ever. The listener
//! binds to the loopback interface only.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use ipplane_domain::killswitch::redact_proxy_url;

/// First port tried for an account; later accounts take the next free one.
pub const BASE_PORT: u16 = 17_080;

/// Where an account's traffic leaves: the pinned IP:port of its proxy plus how to talk to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// `socks5`, `socks5h`, `socks4` is not supported; `http` is HTTP CONNECT.
    pub scheme: String,
    pub ip: IpAddr,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Upstream {
    /// Build from an account's `proxy_url` and its pinned lane address.
    ///
    /// # Errors
    /// A message (never containing credentials) when the scheme is not supported.
    pub fn from_url(url: &str, ip: IpAddr, port: u16) -> Result<Self, String> {
        let Some((scheme, rest)) = url.split_once("://") else {
            return Err(format!(
                "proxy_url `{}` thiếu scheme",
                redact_proxy_url(url)
            ));
        };
        if !["socks5", "socks5h", "http"].contains(&scheme) {
            return Err(format!(
                "cổng cục bộ chưa hỗ trợ scheme `{scheme}` (dùng socks5 hoặc http)"
            ));
        }
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        let cred = authority.rsplit_once('@').map(|(c, _)| c);
        let (user, pass) = match cred.and_then(|c| c.split_once(':')) {
            Some((u, p)) => (Some(pct_decode(u)), Some(pct_decode(p))),
            None => (None, None),
        };
        Ok(Self {
            scheme: scheme.to_owned(),
            ip,
            port,
            user,
            pass,
        })
    }
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn err(m: impl Into<String>) -> io::Error {
    io::Error::other(m.into())
}

/// Connect to the upstream (pinned IP) and ask it to open `host:port`; returns the tunnel.
///
/// # Errors
/// An I/O error when the upstream is unreachable, rejects the credentials or the target.
pub fn connect_via(
    up: &Upstream,
    host: &str,
    port: u16,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect_timeout(&SocketAddr::new(up.ip, up.port), timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    if up.scheme == "http" {
        let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
        if let Some(u) = &up.user {
            let c = format!("{u}:{}", up.pass.as_deref().unwrap_or(""));
            req.push_str(&format!(
                "Proxy-Authorization: Basic {}\r\n",
                b64(c.as_bytes())
            ));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes())?;
        let head = read_head(&mut s)?;
        let status = head.lines().next().unwrap_or("");
        if !status
            .split_whitespace()
            .nth(1)
            .is_some_and(|c| c.starts_with('2'))
        {
            return Err(err(format!("upstream từ chối CONNECT: {status}")));
        }
    } else {
        let auth = up.user.is_some();
        s.write_all(if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] })?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r)?;
        match r {
            [5, 0] => {}
            [5, 2] if auth => {
                let (u, p) = (
                    up.user.as_deref().unwrap_or(""),
                    up.pass.as_deref().unwrap_or(""),
                );
                let mut m = vec![1, u8::try_from(u.len()).map_err(|_| err("user quá dài"))?];
                m.extend_from_slice(u.as_bytes());
                m.push(u8::try_from(p.len()).map_err(|_| err("mật khẩu quá dài"))?);
                m.extend_from_slice(p.as_bytes());
                s.write_all(&m)?;
                s.read_exact(&mut r)?;
                if r[1] != 0 {
                    return Err(err("upstream từ chối đăng nhập SOCKS5"));
                }
            }
            _ => return Err(err("upstream từ chối phương thức SOCKS5")),
        }
        // the target is sent as a name or address; the upstream resolves it, never this machine
        let mut req = vec![5, 1, 0];
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => {
                req.push(1);
                req.extend_from_slice(&a.octets());
            }
            Ok(IpAddr::V6(a)) => {
                req.push(4);
                req.extend_from_slice(&a.octets());
            }
            Err(_) => {
                req.push(3);
                req.push(u8::try_from(host.len()).map_err(|_| err("tên đích quá dài"))?);
                req.extend_from_slice(host.as_bytes());
            }
        }
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req)?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head)?;
        if head[1] != 0 {
            return Err(err(format!("upstream từ chối kết nối (mã {})", head[1])));
        }
        let skip = match head[3] {
            1 => 6,
            4 => 18,
            3 => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l)?;
                usize::from(l[0]) + 2
            }
            _ => return Err(err("SOCKS5 trả địa chỉ lạ")),
        };
        let mut rest = vec![0u8; skip];
        s.read_exact(&mut rest)?;
    }
    s.set_read_timeout(None)?;
    s.set_write_timeout(None)?;
    Ok(s)
}

/// Read up to the blank line that ends an HTTP head (cap 16 KiB).
fn read_head(s: &mut TcpStream) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 16 * 1024 {
            return Err(err("đầu HTTP quá dài"));
        }
        if s.read(&mut b)? == 0 {
            return Err(err("kết nối đóng giữa chừng"));
        }
        buf.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn relay(a: TcpStream, b: TcpStream) {
    let (mut a1, mut b1) = (a.try_clone().ok(), b.try_clone().ok());
    let (mut a2, mut b2) = (a, b);
    let t = std::thread::spawn(move || {
        if let (Some(a1), Some(b1)) = (a1.as_mut(), b1.as_mut()) {
            let _ = io::copy(a1, b1);
            let _ = b1.shutdown(std::net::Shutdown::Write);
        }
    });
    let _ = io::copy(&mut b2, &mut a2);
    let _ = a2.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn split_hostport(t: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(r) = t.strip_prefix('[') {
        let (h, tail) = r.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .map_or(Some(default_port), |p| p.parse().ok())?;
        return Some((h.to_owned(), port));
    }
    match t.rsplit_once(':') {
        Some((h, p)) => Some((h.to_owned(), p.parse().ok()?)),
        None => Some((t.to_owned(), default_port)),
    }
}

fn handle(mut c: TcpStream, up: &Upstream) -> io::Result<()> {
    let timeout = Duration::from_secs(10);
    c.set_read_timeout(Some(timeout))?;
    let mut first = [0u8; 1];
    c.read_exact(&mut first)?;
    if first[0] == 5 {
        // SOCKS5: accept "no authentication" (only local processes can reach this port)
        let mut n = [0u8; 1];
        c.read_exact(&mut n)?;
        let mut methods = vec![0u8; usize::from(n[0])];
        c.read_exact(&mut methods)?;
        if !methods.contains(&0) {
            c.write_all(&[5, 0xff])?;
            return Err(err("client SOCKS5 không có phương thức no-auth"));
        }
        c.write_all(&[5, 0])?;
        let mut h = [0u8; 4];
        c.read_exact(&mut h)?;
        if h[1] != 1 {
            c.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0])?;
            return Err(err("chỉ hỗ trợ lệnh CONNECT"));
        }
        let host = match h[3] {
            1 => {
                let mut a = [0u8; 4];
                c.read_exact(&mut a)?;
                Ipv4Addr::from(a).to_string()
            }
            4 => {
                let mut a = [0u8; 16];
                c.read_exact(&mut a)?;
                std::net::Ipv6Addr::from(a).to_string()
            }
            3 => {
                let mut l = [0u8; 1];
                c.read_exact(&mut l)?;
                let mut d = vec![0u8; usize::from(l[0])];
                c.read_exact(&mut d)?;
                String::from_utf8_lossy(&d).into_owned()
            }
            _ => return Err(err("kiểu địa chỉ SOCKS5 lạ")),
        };
        let mut p = [0u8; 2];
        c.read_exact(&mut p)?;
        let port = u16::from_be_bytes(p);
        return match connect_via(up, &host, port, timeout) {
            Ok(u) => {
                c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
                c.set_read_timeout(None)?;
                relay(c, u);
                Ok(())
            }
            Err(e) => {
                let _ = c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
                Err(e)
            }
        };
    }
    // HTTP proxy request: the first byte is already read
    let mut head = String::from(char::from(first[0]));
    head.push_str(&read_head(&mut c)?);
    let line = head.lines().next().unwrap_or("").to_owned();
    let mut parts = line.split_whitespace();
    let (method, target, ver) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or("HTTP/1.1"),
    );
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_hostport(target, 443).ok_or_else(|| err("đích CONNECT sai"))?;
        return match connect_via(up, &host, port, timeout) {
            Ok(u) => {
                c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
                c.set_read_timeout(None)?;
                relay(c, u);
                Ok(())
            }
            Err(e) => {
                let _ = c.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                Err(e)
            }
        };
    }
    // plain `GET http://host/path`: tunnel to host:80 and send the request in origin form
    let Some(rest) = target.strip_prefix("http://") else {
        let _ = c.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
        return Err(err("chỉ hỗ trợ CONNECT hoặc URL http:// tuyệt đối"));
    };
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_owned()), |(a, p)| (a, format!("/{p}")));
    let (host, port) = split_hostport(authority, 80).ok_or_else(|| err("đích HTTP sai"))?;
    let mut u = match connect_via(up, &host, port, timeout) {
        Ok(u) => u,
        Err(e) => {
            let _ = c.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return Err(e);
        }
    };
    let mut out = format!("{method} {path} {ver}\r\n");
    for l in head.lines().skip(1).filter(|l| !l.is_empty()) {
        if !l.to_ascii_lowercase().starts_with("proxy-") {
            out.push_str(l);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    u.write_all(out.as_bytes())?;
    c.set_read_timeout(None)?;
    relay(c, u);
    Ok(())
}

/// One running local gateway for one account.
pub struct Forwarder {
    port: u16,
    upstream: Arc<Mutex<Upstream>>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl Forwarder {
    /// Listen on `127.0.0.1:port` (0 = any free port).
    ///
    /// # Errors
    /// An I/O error when the port cannot be bound.
    pub fn start(port: u16, upstream: Upstream) -> io::Result<Self> {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        l.set_nonblocking(true)?;
        let port = l.local_addr()?.port();
        let upstream = Arc::new(Mutex::new(upstream));
        let stop = Arc::new(AtomicBool::new(false));
        let (up2, stop2) = (upstream.clone(), stop.clone());
        let accept = std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match l.accept() {
                    Ok((c, _)) => {
                        // an accepted socket inherits the listener's non-blocking mode on Windows
                        let _ = c.set_nonblocking(false);
                        let up = up2.lock().map(|g| g.clone());
                        if let Ok(up) = up {
                            std::thread::spawn(move || {
                                let _ = handle(c, &up);
                            });
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(40));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(200)),
                }
            }
        });
        Ok(Self {
            port,
            upstream,
            stop,
            accept: Some(accept),
        })
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Point the gateway at a new upstream (new connections only; open ones finish as they are).
    pub fn set_upstream(&self, up: Upstream) {
        if let Ok(mut g) = self.upstream.lock() {
            *g = up;
        }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.accept.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Where [`verify_via`] sends its request: an address that always answers, on the HTTPS port
/// first (every proxy allows it) and then on the HTTP port.
pub const VERIFY_TARGETS: [(&str, u16); 2] = [("1.1.1.1", 443), ("1.1.1.1", 80)];

/// Does traffic really pass through `up`? Opens a tunnel to a target, sends one small request
/// and waits for the target's own answer; a proxy that only says "connected" does not count.
/// Returns the time in ms, `None` when no target answered.
#[must_use]
pub fn verify_via(up: &Upstream, targets: &[(&str, u16)], timeout: Duration) -> Option<u32> {
    targets.iter().find_map(|(host, port)| {
        let t = std::time::Instant::now();
        let mut s = connect_via(up, host, *port, timeout).ok()?;
        s.write_all(
            format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .ok()?;
        let mut head = [0u8; 5];
        s.read_exact(&mut head).ok()?;
        // A TLS port answers plain HTTP with an HTTP error page or with a TLS alert record.
        let tls_alert = head[0] == 0x15 && head[1] == 3;
        (&head == b"HTTP/" || tls_alert)
            .then(|| u32::try_from(t.elapsed().as_millis()).unwrap_or(u32::MAX))
    })
}

/// [`verify_via`] through an account's own local gateway: exactly the path its browser uses
/// (local port, engine, upstream proxy, Internet), with no credentials needed.
#[must_use]
pub fn verify_local_port(port: u16, timeout: Duration) -> Option<u32> {
    let gateway = Upstream {
        scheme: "socks5".into(),
        ip: Ipv4Addr::LOCALHOST.into(),
        port,
        user: None,
        pass: None,
    };
    verify_via(&gateway, &VERIFY_TARGETS, timeout)
}

/// All local gateways of a run, keyed by account id, with stable ports (`state/ports.json`).
#[derive(Default)]
pub struct Gateway {
    forwarders: HashMap<String, Forwarder>,
}

fn load_ports(file: &Path) -> HashMap<String, u16> {
    std::fs::read_to_string(file)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_ports(file: &Path, m: &HashMap<String, u16>) {
    if let Ok(t) = serde_json::to_string_pretty(m) {
        let _ = crate::atomic_file::write_atomic(file, t.as_bytes());
    }
}

impl Gateway {
    /// Start (or move) the gateway of `account`. The remembered port is reused so the browser
    /// profile never has to change; a taken port moves to the next free one.
    ///
    /// # Errors
    /// A message when no port can be bound.
    pub fn open(&mut self, root: &Path, account: &str, up: Upstream) -> Result<u16, String> {
        if let Some(f) = self.forwarders.get(account) {
            f.set_upstream(up);
            return Ok(f.port());
        }
        let file = root.join("state/ports.json");
        let mut ports = load_ports(&file);
        let used: Vec<u16> = ports.values().copied().collect();
        let want = ports.get(account).copied().unwrap_or_else(|| {
            (BASE_PORT..BASE_PORT + 2000)
                .find(|p| !used.contains(p))
                .unwrap_or(0)
        });
        let mut candidates = vec![want];
        candidates
            .extend((BASE_PORT..BASE_PORT + 2000).filter(|p| !used.contains(p) && *p != want));
        for p in candidates {
            if let Ok(f) = Forwarder::start(p, up.clone()) {
                let port = f.port();
                ports.insert(account.to_owned(), port);
                save_ports(&file, &ports);
                self.forwarders.insert(account.to_owned(), f);
                return Ok(port);
            }
        }
        Err(format!("không mở được cổng cục bộ cho {account}"))
    }

    /// Re-point an open gateway (after the account's proxy changed); `false` when none is open.
    pub fn update(&self, account: &str, up: Upstream) -> bool {
        self.forwarders
            .get(account)
            .map(|f| f.set_upstream(up))
            .is_some()
    }

    /// Close one account's gateway.
    pub fn close(&mut self, account: &str) {
        self.forwarders.remove(account);
    }

    #[must_use]
    pub fn ports(&self) -> HashMap<String, u16> {
        self.forwarders
            .iter()
            .map(|(k, v)| (k.clone(), v.port()))
            .collect()
    }

    pub fn stop_all(&mut self) {
        self.forwarders.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fake upstream: SOCKS5 (optionally with user/pass) or HTTP CONNECT; records what it was
    /// asked for, then echoes everything it receives.
    pub(super) fn upstream_server(
        kind: &'static str,
        auth: bool,
    ) -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = l.accept() {
                let log = log2.clone();
                std::thread::spawn(move || {
                    if kind == "socks5" {
                        let mut g = [0u8; 2];
                        s.read_exact(&mut g).unwrap();
                        let mut m = vec![0u8; usize::from(g[1])];
                        s.read_exact(&mut m).unwrap();
                        if auth {
                            s.write_all(&[5, 2]).unwrap();
                            let mut h = [0u8; 2];
                            s.read_exact(&mut h).unwrap();
                            let mut u = vec![0u8; usize::from(h[1])];
                            s.read_exact(&mut u).unwrap();
                            let mut pl = [0u8; 1];
                            s.read_exact(&mut pl).unwrap();
                            let mut p = vec![0u8; usize::from(pl[0])];
                            s.read_exact(&mut p).unwrap();
                            log.lock().unwrap().push(format!(
                                "auth {}:{}",
                                String::from_utf8_lossy(&u),
                                String::from_utf8_lossy(&p)
                            ));
                            s.write_all(&[1, 0]).unwrap();
                        } else {
                            s.write_all(&[5, 0]).unwrap();
                        }
                        let mut r = [0u8; 4];
                        s.read_exact(&mut r).unwrap();
                        let host = if r[3] == 3 {
                            let mut l = [0u8; 1];
                            s.read_exact(&mut l).unwrap();
                            let mut d = vec![0u8; usize::from(l[0])];
                            s.read_exact(&mut d).unwrap();
                            String::from_utf8_lossy(&d).into_owned()
                        } else {
                            let mut a = [0u8; 4];
                            s.read_exact(&mut a).unwrap();
                            Ipv4Addr::from(a).to_string()
                        };
                        let mut p = [0u8; 2];
                        s.read_exact(&mut p).unwrap();
                        log.lock()
                            .unwrap()
                            .push(format!("connect {host}:{}", u16::from_be_bytes(p)));
                        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                    } else {
                        let head = read_head(&mut s).unwrap();
                        let mut it = head.lines();
                        log.lock().unwrap().push(it.next().unwrap().to_owned());
                        for l in it {
                            if l.to_ascii_lowercase().starts_with("proxy-authorization") {
                                log.lock().unwrap().push(l.to_owned());
                            }
                        }
                        s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                    }
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 || s.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, log)
    }

    fn up(scheme: &str, port: u16, user: Option<&str>) -> Upstream {
        Upstream {
            scheme: scheme.into(),
            ip: "127.0.0.1".parse().unwrap(),
            port,
            user: user.map(str::to_owned),
            pass: user.map(|_| "p@ss".to_owned()),
        }
    }

    /// A SOCKS5 proxy that accepts every CONNECT and then plays the target with `answer`.
    fn answering_upstream(answer: &'static [u8]) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = l.accept() {
                let _ = s.read_exact(&mut [0u8; 3]);
                let _ = s.write_all(&[5, 0]);
                let mut r = [0u8; 5];
                let _ = s.read_exact(&mut r);
                let rest = if r[3] == 3 { usize::from(r[4]) + 2 } else { 5 };
                let _ = s.read_exact(&mut vec![0u8; rest]);
                let _ = s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                let _ = s.read(&mut [0u8; 512]);
                let _ = s.write_all(answer);
            }
        });
        port
    }

    #[test]
    fn verify_needs_an_answer_from_the_target_not_just_a_connected_reply() {
        let t = Duration::from_secs(2);
        let check = |port| verify_via(&up("socks5", port, None), &VERIFY_TARGETS, t);
        assert!(check(answering_upstream(b"HTTP/1.1 400 Bad Request\r\n\r\n")).is_some());
        assert!(check(answering_upstream(&[0x15, 3, 1, 0, 2, 2, 70])).is_some());
        assert!(
            check(answering_upstream(b"")).is_none(),
            "connected, then silence"
        );
        let (echo, _) = upstream_server("socks5", false);
        assert!(check(echo).is_none(), "an echo is not the target");
    }

    #[test]
    fn verify_through_the_local_gateway_follows_the_upstream() {
        let t = Duration::from_secs(2);
        let good = answering_upstream(b"HTTP/1.1 301 Moved\r\n\r\n");
        let mut f = Forwarder::start(0, up("socks5", good, None)).unwrap();
        assert!(verify_local_port(f.port(), t).is_some());
        // the proxy goes away: the very next check fails
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        f.set_upstream(up("socks5", dead_port, None));
        assert!(verify_local_port(f.port(), t).is_none());
        // the engine goes away: the port itself is closed
        f.stop();
        assert!(verify_local_port(f.port(), t).is_none());
    }

    fn socks_client(port: u16, host: &str, target_port: u16) -> io::Result<TcpStream> {
        let mut s = TcpStream::connect(("127.0.0.1", port))?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.write_all(&[5, 1, 0])?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r)?;
        assert_eq!(r, [5, 0]);
        let mut req = vec![5, 1, 0, 3, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&target_port.to_be_bytes());
        s.write_all(&req)?;
        let mut h = [0u8; 10];
        s.read_exact(&mut h)?;
        if h[1] != 0 {
            return Err(err(format!("refused {}", h[1])));
        }
        Ok(s)
    }

    #[test]
    fn socks5_client_goes_through_a_socks5_upstream_that_gets_the_credentials_and_the_name() {
        let (uport, log) = upstream_server("socks5", true);
        let f = Forwarder::start(0, up("socks5", uport, Some("bob"))).unwrap();
        let mut c = socks_client(f.port(), "example.test", 443).unwrap();
        c.write_all(b"hello").unwrap();
        let mut b = [0u8; 5];
        c.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"hello", "bytes flow both ways");
        let l = log.lock().unwrap().clone();
        assert_eq!(l, ["auth bob:p@ss", "connect example.test:443"]);
    }

    #[test]
    fn http_connect_client_goes_through_an_http_upstream_with_basic_auth() {
        let (uport, log) = upstream_server("http", true);
        let f = Forwarder::start(0, up("http", uport, Some("bob"))).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", f.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
            .unwrap();
        let reply = read_head(&mut c).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        c.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
        let l = log.lock().unwrap().clone();
        assert_eq!(l[0], "CONNECT example.test:443 HTTP/1.1");
        assert!(l[1].ends_with("Ym9iOnBAc3M="), "Basic bob:p@ss: {}", l[1]);
    }

    #[test]
    fn a_dead_upstream_is_an_error_for_the_client_and_never_a_direct_connection() {
        let dead = {
            let t = TcpListener::bind("127.0.0.1:0").unwrap();
            t.local_addr().unwrap().port()
        };
        // a "target" that is reachable directly: it must never see a connection
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        target.set_nonblocking(true).unwrap();
        let tport = target.local_addr().unwrap().port();
        let f = Forwarder::start(0, up("socks5", dead, None)).unwrap();
        assert!(socks_client(f.port(), "127.0.0.1", tport).is_err());
        std::thread::sleep(Duration::from_millis(100));
        assert!(target.accept().is_err(), "no direct fallback to the target");
    }

    #[test]
    fn upstream_can_be_swapped_for_new_connections_and_unsupported_schemes_are_refused() {
        let (p1, log1) = upstream_server("socks5", false);
        let (p2, log2) = upstream_server("socks5", false);
        let f = Forwarder::start(0, up("socks5", p1, None)).unwrap();
        drop(socks_client(f.port(), "a.test", 1).unwrap());
        f.set_upstream(up("socks5", p2, None));
        drop(socks_client(f.port(), "b.test", 2).unwrap());
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(log1.lock().unwrap().as_slice(), ["connect a.test:1"]);
        assert_eq!(log2.lock().unwrap().as_slice(), ["connect b.test:2"]);
        let e = Upstream::from_url("socks4://u:secret@1.2.3.4:1", "1.2.3.4".parse().unwrap(), 1)
            .unwrap_err();
        assert!(!e.contains("secret"));
        let u = Upstream::from_url(
            "socks5://us%40er:p%3Aw@1.2.3.4:1080",
            "1.2.3.4".parse().unwrap(),
            1080,
        )
        .unwrap();
        assert_eq!(
            (u.user.as_deref(), u.pass.as_deref()),
            (Some("us@er"), Some("p:w"))
        );
    }

    #[test]
    fn gateway_gives_each_account_a_stable_loopback_port_and_stops_cleanly() {
        let _ports = super::tests_support::gateway_ports();
        let d = tempfile::tempdir().unwrap();
        let (p, _) = upstream_server("socks5", false);
        let mut g = Gateway::default();
        let a = g.open(d.path(), "acc_a", up("socks5", p, None)).unwrap();
        let b = g.open(d.path(), "acc_b", up("socks5", p, None)).unwrap();
        assert_ne!(a, b);
        assert!(a >= BASE_PORT);
        assert_eq!(
            g.open(d.path(), "acc_a", up("socks5", p, None)).unwrap(),
            a,
            "same account, same port"
        );
        g.stop_all();
        // a new run reuses the remembered ports
        let mut g2 = Gateway::default();
        assert_eq!(
            g2.open(d.path(), "acc_a", up("socks5", p, None)).unwrap(),
            a
        );
        assert_eq!(
            g2.open(d.path(), "acc_b", up("socks5", p, None)).unwrap(),
            b
        );
        // only loopback is ever bound
        assert!(TcpStream::connect_timeout(
            &SocketAddr::new("127.0.0.1".parse().unwrap(), a),
            Duration::from_secs(1)
        )
        .is_ok());
    }

    #[test]
    fn plain_http_requests_are_forwarded_in_origin_form_without_proxy_headers() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let (uport, _) = (l.local_addr().unwrap().port(), ());
        let seen = Arc::new(Mutex::new(String::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _connect = read_head(&mut s).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            let head = read_head(&mut s).unwrap();
            *seen2.lock().unwrap() = head;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
        });
        let f = Forwarder::start(0, up("http", uport, None)).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", f.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(b"GET http://site.test/a?b=1 HTTP/1.1\r\nHost: site.test\r\nProxy-Connection: keep-alive\r\n\r\n").unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        assert!(String::from_utf8_lossy(&out).contains("ok"));
        let head = seen.lock().unwrap().clone();
        assert!(head.starts_with("GET /a?b=1 HTTP/1.1"), "{head}");
        assert!(!head.to_ascii_lowercase().contains("proxy-connection"));
    }
}

/// Test helpers shared with other modules' tests.
#[cfg(test)]
pub(crate) mod tests_support {
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

    /// Tests that open real gateways share the port range from `BASE_PORT`: one at a time, or a
    /// port one test just closed is reopened by another.
    pub fn gateway_ports() -> MutexGuard<'static, ()> {
        static PORTS: Mutex<()> = Mutex::new(());
        PORTS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A fake no-auth SOCKS5 proxy on loopback: logs `connect host:port`, then echoes.
    pub fn upstream_socks() -> (u16, Arc<Mutex<Vec<String>>>) {
        super::tests::upstream_server("socks5", false)
    }
}
