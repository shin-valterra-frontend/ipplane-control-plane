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
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use ipplane_domain::error::{NetFailKind, Signal};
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

/// Quiet time before the first keepalive probe, time between probes, and how many may go
/// unanswered. A connection is given up after about 3 minutes without a sign of life: long enough
/// for a phone to change cells or cross a dead spot, short enough to keep the NAT entries of
/// mobile networks (minutes) alive.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_EVERY: Duration = Duration::from_secs(15);
const KEEPALIVE_TRIES: u32 = 8;

/// Send small writes at once and notice a peer that vanished. Best effort: a socket that refuses
/// an option still carries traffic.
fn tune(s: &TcpStream) {
    let _ = s.set_nodelay(true);
    let probes = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_EVERY)
        .with_retries(KEEPALIVE_TRIES);
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&probes);
}

/// Whose fault it is that a tunnel could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The proxy is down, silent or refuses this account.
    Proxy(NetFailKind),
    /// The proxy answered 429, with its `Retry-After` if it gave one.
    Throttled(Option<Duration>),
    /// The proxy works; the target does not, or it cannot be told apart.
    Target,
    /// This machine: no network, or a local rule forbids the connection.
    Local,
}

impl Cause {
    fn of_connect(e: &io::Error) -> Self {
        use io::ErrorKind as K;
        match e.kind() {
            K::NetworkUnreachable
            | K::NetworkDown
            | K::PermissionDenied
            | K::AddrInUse
            | K::AddrNotAvailable => Self::Local,
            _ => Self::of_proxy(e),
        }
    }

    fn of_proxy(e: &io::Error) -> Self {
        use io::ErrorKind as K;
        Self::Proxy(match e.kind() {
            K::TimedOut | K::WouldBlock => NetFailKind::Timeout,
            K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe | K::UnexpectedEof => {
                NetFailKind::TcpReset
            }
            _ => NetFailKind::Unreachable,
        })
    }

    /// What the state machine should hear; `None` when the proxy is not to blame.
    fn signal(self) -> Option<Signal> {
        match self {
            Self::Proxy(kind) => Some(Signal::NetFail { kind }),
            Self::Throttled(retry_after) => Some(Signal::Throttle {
                retry_after,
                hit_count: 1,
            }),
            Self::Target | Self::Local => None,
        }
    }
}

/// Why [`open_via`] failed.
#[derive(Debug)]
pub struct OpenError {
    pub cause: Cause,
    pub error: io::Error,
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
    open_via(up, host, port, timeout).map_err(|e| e.error)
}

/// [`connect_via`] that also tells whose fault a failure is.
///
/// # Errors
/// [`OpenError`] when the upstream is unreachable, rejects the credentials or the target.
pub fn open_via(
    up: &Upstream,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, OpenError> {
    let mut s = TcpStream::connect_timeout(&SocketAddr::new(up.ip, up.port), timeout)
        .and_then(|s| {
            tune(&s);
            s.set_read_timeout(Some(timeout))?;
            s.set_write_timeout(Some(timeout))?;
            Ok(s)
        })
        .map_err(|error| OpenError {
            cause: Cause::of_connect(&error),
            error,
        })?;
    if up.scheme == "http" {
        http_connect(&mut s, up, host, port)?;
    } else {
        // until it has accepted the login only the proxy can be at fault, after that the target
        socks5_login(&mut s, up).map_err(|error| OpenError {
            cause: Cause::of_proxy(&error),
            error,
        })?;
        socks5_connect(&mut s, host, port).map_err(target_error)?;
    }
    s.set_read_timeout(None)
        .and_then(|()| s.set_write_timeout(None))
        .map_err(target_error)?;
    Ok(s)
}

fn target_error(error: io::Error) -> OpenError {
    OpenError {
        cause: Cause::Target,
        error,
    }
}

fn http_connect(s: &mut TcpStream, up: &Upstream, host: &str, port: u16) -> Result<(), OpenError> {
    let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if let Some(u) = &up.user {
        let c = format!("{u}:{}", up.pass.as_deref().unwrap_or(""));
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            b64(c.as_bytes())
        ));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(target_error)?;
    let head = read_head(s).map_err(target_error)?;
    let status = head.lines().next().unwrap_or("");
    let code = status.split_whitespace().nth(1).unwrap_or("");
    if code.starts_with('2') {
        return Ok(());
    }
    Err(OpenError {
        cause: match code {
            "407" => Cause::Proxy(NetFailKind::Unreachable),
            "429" => Cause::Throttled(retry_after(&head)),
            _ => Cause::Target,
        },
        error: err(format!("upstream từ chối CONNECT: {status}")),
    })
}

/// `Retry-After` in seconds (the date form is not worth a calendar here).
fn retry_after(head: &str) -> Option<Duration> {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .map(Duration::from_secs)
}

fn socks5_login(s: &mut TcpStream, up: &Upstream) -> io::Result<()> {
    let auth = up.user.is_some();
    s.write_all(if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] })?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r)?;
    match r {
        [5, 0] => Ok(()),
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
            Ok(())
        }
        _ => Err(err("upstream từ chối phương thức SOCKS5")),
    }
}

fn socks5_connect(s: &mut TcpStream, host: &str, port: u16) -> io::Result<()> {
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
    s.read_exact(&mut rest)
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

/// Copy both ways between client `a` and upstream `b`. `answered` is called when the first bytes
/// come back from the upstream: only then is it known to work.
fn relay(a: TcpStream, b: TcpStream, answered: &dyn Fn()) {
    let (mut a1, mut b1) = (a.try_clone().ok(), b.try_clone().ok());
    let (mut a2, mut b2) = (a, b);
    let t = std::thread::spawn(move || {
        if let (Some(a1), Some(b1)) = (a1.as_mut(), b1.as_mut()) {
            let _ = io::copy(a1, b1);
            let _ = b1.shutdown(std::net::Shutdown::Write);
        }
    });
    let mut first = [0u8; 8 * 1024];
    if let Ok(n) = b2.read(&mut first) {
        if n > 0 {
            answered();
            if a2.write_all(&first[..n]).is_ok() {
                let _ = io::copy(&mut b2, &mut a2);
            }
        }
    }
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

fn handle(mut c: TcpStream, up: &Upstream, report: &dyn Fn(Signal)) -> io::Result<()> {
    let timeout = Duration::from_secs(10);
    let open = |host: &str, port: u16| {
        open_via(up, host, port, timeout).map_err(|e| {
            if let Some(s) = e.cause.signal() {
                report(s);
            }
            e.error
        })
    };
    let answered = || report(Signal::Healthy);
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
        return match open(&host, port) {
            Ok(u) => {
                c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
                c.set_read_timeout(None)?;
                relay(c, u, &answered);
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
        return match open(&host, port) {
            Ok(u) => {
                c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
                c.set_read_timeout(None)?;
                relay(c, u, &answered);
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
    let mut u = match open(&host, port) {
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
    relay(c, u, &answered);
    Ok(())
}

/// Told about every connection result that says something about the upstream proxy.
pub type Report = Arc<dyn Fn(Signal) + Send + Sync>;

/// A client socket ready to be served.
fn accepted(c: TcpStream) -> TcpStream {
    // an accepted socket inherits the listener's non-blocking mode on Windows
    let _ = c.set_nonblocking(false);
    tune(&c);
    c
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
        Self::start_reporting(port, upstream, Arc::new(|_| {}))
    }

    /// Like [`start`](Self::start), telling `report` how the upstream behaves.
    ///
    /// # Errors
    /// An I/O error when the port cannot be bound.
    pub fn start_reporting(port: u16, upstream: Upstream, report: Report) -> io::Result<Self> {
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
                        let c = accepted(c);
                        let up = up2.lock().map(|g| g.clone());
                        if let Ok(up) = up {
                            let report = report.clone();
                            std::thread::spawn(move || {
                                let _ = handle(c, &up, &*report);
                            });
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(40));
                    }
                    // the client gave up before it was served
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                        ) => {}
                    Err(_) => {
                        // the port is open but cannot take connections
                        report(Signal::NetFail {
                            kind: NetFailKind::Unreachable,
                        });
                        std::thread::sleep(Duration::from_millis(200));
                    }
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

/// Where [`check_via`] sends its request: an address that always answers, on the HTTPS port
/// first (every proxy allows it) and then on the HTTP port.
pub const VERIFY_TARGETS: [(&str, u16); 2] = [("1.1.1.1", 443), ("1.1.1.1", 80)];

/// Result of sending one small request through a proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// The target answered, after this many ms.
    Passed(u32),
    /// The target answered 429: traffic passes, but there is too much of it from this proxy.
    Throttled(u32),
    Failed,
}

/// Does traffic really pass through `up`? Opens a tunnel to a target, sends one small request
/// and waits for the target's own answer; a proxy that only says "connected" does not count.
#[must_use]
pub fn check_via(up: &Upstream, targets: &[(&str, u16)], timeout: Duration) -> Check {
    targets
        .iter()
        .find_map(|(host, port)| ask(up, host, *port, timeout).ok()?)
        .unwrap_or(Check::Failed)
}

/// `None` when what answered is not a web server.
fn ask(up: &Upstream, host: &str, port: u16, timeout: Duration) -> io::Result<Option<Check>> {
    let t = std::time::Instant::now();
    let mut s = connect_via(up, host, port, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.write_all(
        format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )?;
    let mut head = [0u8; 12]; // "HTTP/1.1 429"
    s.read_exact(&mut head[..5])?;
    let ms = u32::try_from(t.elapsed().as_millis()).unwrap_or(u32::MAX);
    // A TLS port answers plain HTTP with an HTTP error page or with a TLS alert record.
    if head[0] == 0x15 && head[1] == 3 {
        return Ok(Some(Check::Passed(ms)));
    }
    if &head[..5] != b"HTTP/" {
        return Ok(None);
    }
    let throttled = s.read_exact(&mut head[5..]).is_ok() && head.ends_with(b" 429");
    Ok(Some(if throttled {
        Check::Throttled(ms)
    } else {
        Check::Passed(ms)
    }))
}

/// [`check_via`] through an account's own local gateway: exactly the path its browser uses
/// (local port, engine, upstream proxy, Internet), with no credentials needed.
#[must_use]
pub fn check_local_port(port: u16, timeout: Duration) -> Check {
    let gateway = Upstream {
        scheme: "socks5".into(),
        ip: Ipv4Addr::LOCALHOST.into(),
        port,
        user: None,
        pass: None,
    };
    check_via(&gateway, &VERIFY_TARGETS, timeout)
}

/// All local gateways of a run, keyed by account id, with stable ports (`state/ports.json`).
pub struct Gateway {
    forwarders: HashMap<String, Forwarder>,
    tx: Sender<(String, Signal)>,
    rx: Receiver<(String, Signal)>,
}

impl Default for Gateway {
    fn default() -> Self {
        let (tx, rx) = channel();
        Self {
            forwarders: HashMap::new(),
            tx,
            rx,
        }
    }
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
            let (tx, who) = (self.tx.clone(), account.to_owned());
            let report: Report = Arc::new(move |s| {
                let _ = tx.send((who.clone(), s));
            });
            if let Ok(f) = Forwarder::start_reporting(p, up.clone(), report) {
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

    /// Connection results since the last call, oldest first.
    #[must_use]
    pub fn drain(&self) -> Vec<(String, Signal)> {
        self.rx.try_iter().collect()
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
        let check = |port| check_via(&up("socks5", port, None), &VERIFY_TARGETS, t);
        assert!(check(answering_upstream(b"HTTP/1.1 400 Bad Request\r\n\r\n")) != Check::Failed);
        assert!(check(answering_upstream(&[0x15, 3, 1, 0, 2, 2, 70])) != Check::Failed);
        assert_eq!(
            check(answering_upstream(b"")),
            Check::Failed,
            "connected, then silence"
        );
        assert!(matches!(
            check(answering_upstream(
                b"HTTP/1.1 429 Too Many Requests\r\n\r\n"
            )),
            Check::Throttled(_)
        ));
        let (echo, _) = upstream_server("socks5", false);
        assert_eq!(check(echo), Check::Failed, "an echo is not the target");
    }

    #[test]
    fn a_target_that_connects_and_stays_silent_fails_in_time() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut open = Vec::new();
            while let Ok((mut s, _)) = l.accept() {
                let _ = s.read(&mut [0u8; 512]);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                open.push(s);
            }
        });
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let t = Duration::from_millis(300);
            tx.send(check_via(&up("http", port, None), &VERIFY_TARGETS, t))
        });
        let got = rx.recv_timeout(Duration::from_secs(5));
        assert_eq!(got, Ok(Check::Failed), "timed out, not hanging");
    }

    #[test]
    fn verify_through_the_local_gateway_follows_the_upstream() {
        let t = Duration::from_secs(2);
        let good = answering_upstream(b"HTTP/1.1 301 Moved\r\n\r\n");
        let mut f = Forwarder::start(0, up("socks5", good, None)).unwrap();
        assert!(matches!(check_local_port(f.port(), t), Check::Passed(_)));
        // the proxy goes away: the very next check fails
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        f.set_upstream(up("socks5", dead_port, None));
        assert_eq!(check_local_port(f.port(), t), Check::Failed);
        // the engine goes away: the port itself is closed
        f.stop();
        assert_eq!(check_local_port(f.port(), t), Check::Failed);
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

    fn assert_tuned(s: &TcpStream) {
        assert!(s.nodelay().unwrap(), "no Nagle delay");
        let o = socket2::SockRef::from(s);
        assert!(o.keepalive().unwrap());
        #[cfg(unix)]
        assert_eq!(
            (
                o.tcp_keepalive_time().unwrap(),
                o.tcp_keepalive_interval().unwrap(),
                o.tcp_keepalive_retries().unwrap()
            ),
            (KEEPALIVE_IDLE, KEEPALIVE_EVERY, KEEPALIVE_TRIES)
        );
    }

    #[test]
    fn both_sides_of_the_gateway_send_at_once_and_probe_a_silent_peer() {
        let (p, _) = upstream_server("socks5", false);
        let t = Duration::from_secs(2);
        assert_tuned(&open_via(&up("socks5", p, None), "example.test", 443, t).unwrap());
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert_tuned(&accepted(l.accept().unwrap().0));
        // never so eager that a phone changing cells loses its connections
        assert!(KEEPALIVE_IDLE + KEEPALIVE_EVERY * KEEPALIVE_TRIES >= Duration::from_secs(120));
    }

    /// A proxy that reads something, sends `reply` and closes.
    fn blunt_upstream(reply: &'static [u8]) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = l.accept() {
                let _ = s.read(&mut [0u8; 512]);
                let _ = s.write_all(reply);
            }
        });
        port
    }

    /// What the gateway reports about `up` when a client opens one connection and says hello.
    fn reported(up: Upstream) -> Vec<Signal> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let f = Forwarder::start_reporting(0, up, Arc::new(move |s| s2.lock().unwrap().push(s)))
            .unwrap();
        if let Ok(mut c) = socks_client(f.port(), "example.test", 443) {
            let _ = c.write_all(b"hello");
            let _ = c.read(&mut [0u8; 5]);
        }
        std::thread::sleep(Duration::from_millis(100));
        let v = seen.lock().unwrap().clone();
        v
    }

    fn unreachable() -> Signal {
        Signal::NetFail {
            kind: NetFailKind::Unreachable,
        }
    }

    #[test]
    fn a_dead_or_rejecting_proxy_is_reported_as_a_failure() {
        let dead = {
            let t = TcpListener::bind("127.0.0.1:0").unwrap();
            t.local_addr().unwrap().port()
        };
        assert_eq!(reported(up("socks5", dead, None)), [unreachable()]);
        // wants a login we do not have
        let p = blunt_upstream(&[5, 0xff]);
        assert_eq!(reported(up("socks5", p, None)), [unreachable()]);
        let p = blunt_upstream(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
        assert_eq!(reported(up("http", p, None)), [unreachable()]);
    }

    #[test]
    fn a_429_from_the_proxy_is_a_throttle_never_a_failure() {
        let p = blunt_upstream(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\n\r\n");
        assert_eq!(
            reported(up("http", p, None)),
            [Signal::Throttle {
                retry_after: Some(Duration::from_secs(7)),
                hit_count: 1
            }]
        );
    }

    #[test]
    fn a_dead_site_says_nothing_about_the_proxy() {
        let p = blunt_upstream(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        assert_eq!(reported(up("http", p, None)), []);
        // connected, but not a single byte came back: not a success either
        assert_eq!(reported(up("socks5", answering_upstream(b""), None)), []);
    }

    #[test]
    fn bytes_from_the_target_are_reported_as_healthy() {
        let (p, _) = upstream_server("socks5", false);
        assert_eq!(reported(up("socks5", p, None)), [Signal::Healthy]);
    }

    #[test]
    fn the_gateway_names_the_account_of_each_result() {
        let _ports = super::tests_support::gateway_ports();
        let d = tempfile::tempdir().unwrap();
        let mut g = Gateway::default();
        let p = blunt_upstream(&[5, 0xff]);
        let port = g.open(d.path(), "acc_a", up("socks5", p, None)).unwrap();
        assert!(socks_client(port, "example.test", 443).is_err());
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(g.drain(), [("acc_a".to_owned(), unreachable())]);
        assert_eq!(g.drain(), [], "told once");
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
