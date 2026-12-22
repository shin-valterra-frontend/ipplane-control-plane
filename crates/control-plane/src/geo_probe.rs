//! "Kiểm tra IP thật": ask a lightweight endpoint which country/ASN the proxy's *exit* IP has,
//! by making the request **through that proxy** (SOCKS5 or HTTP proxy). It never connects to the
//! target directly: an unsupported scheme is an error, not a fallback, so the machine's own IP is
//! never the one that reaches the endpoint. The target host name is sent to the proxy (SOCKS5
//! domain address type), so it is not even resolved locally.
//!
//! Only plain-HTTP endpoints are supported (no TLS stack in the control plane).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Default endpoint: returns `status`, `countryCode`, `as`, `query` as JSON over plain HTTP.
pub const DEFAULT_TARGET: Target = Target {
    host: "ip-api.com",
    port: 80,
    path: "/json/?fields=status,countryCode,as,query",
};

/// Where to ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub host: &'static str,
    pub port: u16,
    pub path: &'static str,
}

/// What the endpoint saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    /// Exit IP as seen by the endpoint.
    pub exit_ip: String,
    /// ISO country, normalised (`GB` becomes `UK`).
    pub country: String,
    pub asn: Option<String>,
}

/// Why a probe failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// The proxy URL scheme cannot be probed through (and we never go direct).
    Unsupported(String),
    /// Connection, protocol or parse failure.
    Failed(String),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(s) => {
                write!(f, "không hỗ trợ probe qua `{s}` (không bao giờ đi thẳng)")
            }
            Self::Failed(s) => write!(f, "probe thất bại: {s}"),
        }
    }
}

impl std::error::Error for ProbeError {}

fn failed(e: impl std::fmt::Display) -> ProbeError {
    ProbeError::Failed(e.to_string())
}

struct Proxy {
    scheme: String,
    host: String,
    port: u16,
    user: Option<String>,
    pass: Option<String>,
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

fn parse_proxy(url: &str) -> Result<Proxy, ProbeError> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| {
        ProbeError::Unsupported(url.split('@').next_back().unwrap_or("?").to_owned())
    })?;
    if !["socks5", "socks5h", "http"].contains(&scheme) {
        return Err(ProbeError::Unsupported(scheme.to_owned()));
    }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let (cred, hostport) = authority
        .rsplit_once('@')
        .map_or((None, authority), |(c, h)| (Some(c), h));
    let (host, port) = hostport
        .rsplit_once(':')
        .and_then(|(h, p)| {
            Some((
                h.trim_matches(['[', ']']).to_owned(),
                p.parse::<u16>().ok()?,
            ))
        })
        .ok_or_else(|| failed("proxy_url needs host:port"))?;
    let (user, pass) = match cred.and_then(|c| c.split_once(':')) {
        Some((u, p)) => (Some(pct_decode(u)), Some(pct_decode(p))),
        None => (None, None),
    };
    Ok(Proxy {
        scheme: scheme.to_owned(),
        host,
        port,
        user,
        pass,
    })
}

fn connect(p: &Proxy, timeout: Duration) -> Result<TcpStream, ProbeError> {
    let addr = (p.host.as_str(), p.port)
        .to_socket_addrs()
        .map_err(failed)?
        .next()
        .ok_or_else(|| failed("proxy host does not resolve"))?;
    let s = TcpStream::connect_timeout(&addr, timeout).map_err(failed)?;
    s.set_read_timeout(Some(timeout)).map_err(failed)?;
    s.set_write_timeout(Some(timeout)).map_err(failed)?;
    Ok(s)
}

fn socks5_connect(s: &mut TcpStream, p: &Proxy, t: &Target) -> Result<(), ProbeError> {
    let auth = p.user.is_some();
    let greeting: &[u8] = if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] };
    s.write_all(greeting).map_err(failed)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).map_err(failed)?;
    match r {
        [5, 0] => {}
        [5, 2] if auth => {
            let (u, pw) = (
                p.user.as_deref().unwrap_or(""),
                p.pass.as_deref().unwrap_or(""),
            );
            let mut m = vec![1, u8::try_from(u.len()).map_err(failed)?];
            m.extend_from_slice(u.as_bytes());
            m.push(u8::try_from(pw.len()).map_err(failed)?);
            m.extend_from_slice(pw.as_bytes());
            s.write_all(&m).map_err(failed)?;
            s.read_exact(&mut r).map_err(failed)?;
            if r[1] != 0 {
                return Err(failed("SOCKS5 authentication rejected"));
            }
        }
        _ => return Err(failed("SOCKS5 method refused")),
    }
    // CONNECT with a domain-name address: the proxy resolves the target, not this machine.
    let mut req = vec![5, 1, 0, 3, u8::try_from(t.host.len()).map_err(failed)?];
    req.extend_from_slice(t.host.as_bytes());
    req.extend_from_slice(&t.port.to_be_bytes());
    s.write_all(&req).map_err(failed)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(failed)?;
    if head[1] != 0 {
        return Err(failed(format!("SOCKS5 connect refused (code {})", head[1])));
    }
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).map_err(failed)?;
            usize::from(l[0]) + 2
        }
        _ => return Err(failed("SOCKS5 bad address type")),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).map_err(failed)?;
    Ok(())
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

fn parse_response(raw: &[u8]) -> Result<ProbeResult, ProbeError> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| failed("no HTTP response"))?;
    if !head.lines().next().unwrap_or("").contains(" 200") {
        return Err(failed(format!(
            "endpoint answered `{}`",
            head.lines().next().unwrap_or("")
        )));
    }
    let v: serde_json::Value = serde_json::from_str(body.trim()).map_err(failed)?;
    if v["status"].as_str().is_some_and(|s| s != "success") {
        return Err(failed("endpoint reported failure"));
    }
    let country = v["countryCode"]
        .as_str()
        .ok_or_else(|| failed("no countryCode in answer"))?;
    Ok(ProbeResult {
        exit_ip: v["query"].as_str().unwrap_or("").to_owned(),
        country: crate::geo::normalize(country),
        asn: v["as"].as_str().map(str::to_owned),
    })
}

/// Ask `target` which country/ASN it sees, going **through** `proxy_url`.
///
/// # Errors
/// [`ProbeError::Unsupported`] for a scheme that cannot be proxied (never a direct fallback),
/// [`ProbeError::Failed`] for connection or protocol problems.
pub fn probe_via_proxy(
    proxy_url: &str,
    target: &Target,
    timeout: Duration,
) -> Result<ProbeResult, ProbeError> {
    let p = parse_proxy(proxy_url)?;
    let mut s = connect(&p, timeout)?;
    let request_line = if p.scheme == "http" {
        format!(
            "GET http://{}:{}{} HTTP/1.1\r\n",
            target.host, target.port, target.path
        )
    } else {
        socks5_connect(&mut s, &p, target)?;
        format!("GET {} HTTP/1.1\r\n", target.path)
    };
    let mut req = format!(
        "{request_line}Host: {}\r\nAccept: application/json\r\nConnection: close\r\n",
        target.host
    );
    if p.scheme == "http" {
        if let Some(u) = &p.user {
            let cred = format!("{u}:{}", p.pass.as_deref().unwrap_or(""));
            req.push_str(&format!(
                "Proxy-Authorization: Basic {}\r\n",
                b64(cred.as_bytes())
            ));
        }
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(failed)?;
    let mut raw = Vec::new();
    s.take(64 * 1024).read_to_end(&mut raw).map_err(failed)?;
    parse_response(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    const T: Target = Target {
        host: "probe.invalid",
        port: 80,
        path: "/json/?fields=x",
    };
    const BODY: &str = "{\"status\":\"success\",\"countryCode\":\"GB\",\"as\":\"AS812 Rogers\",\"query\":\"198.51.100.7\"}";

    fn http_ok() -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{BODY}",
            BODY.len()
        )
        .into_bytes()
    }

    fn read_until_blank(s: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).unwrap_or(0) == 0 {
                break;
            }
            buf.push(b[0]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// Fake SOCKS5 proxy: records what it was asked to connect to and the HTTP request it relayed.
    fn socks_server(require_auth: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).unwrap();
            let mut methods = vec![0u8; usize::from(g[1])];
            s.read_exact(&mut methods).unwrap();
            if require_auth {
                s.write_all(&[5, 2]).unwrap();
                let mut h = [0u8; 2];
                s.read_exact(&mut h).unwrap();
                let mut u = vec![0u8; usize::from(h[1])];
                s.read_exact(&mut u).unwrap();
                let mut pl = [0u8; 1];
                s.read_exact(&mut pl).unwrap();
                let mut p = vec![0u8; usize::from(pl[0])];
                s.read_exact(&mut p).unwrap();
                log2.lock().unwrap().push(format!(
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
            assert_eq!(
                r[3], 3,
                "target must be sent as a domain name, not resolved locally"
            );
            let mut l = [0u8; 1];
            s.read_exact(&mut l).unwrap();
            let mut host = vec![0u8; usize::from(l[0])];
            s.read_exact(&mut host).unwrap();
            let mut port = [0u8; 2];
            s.read_exact(&mut port).unwrap();
            log2.lock().unwrap().push(format!(
                "connect {}:{}",
                String::from_utf8_lossy(&host),
                u16::from_be_bytes(port)
            ));
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            log2.lock().unwrap().push(read_until_blank(&mut s));
            s.write_all(&http_ok()).unwrap();
        });
        (port, log)
    }

    #[test]
    fn probes_through_socks5_sending_the_host_name_to_the_proxy() {
        let (port, log) = socks_server(false);
        let r = probe_via_proxy(
            &format!("socks5://127.0.0.1:{port}"),
            &T,
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(
            r,
            ProbeResult {
                exit_ip: "198.51.100.7".into(),
                country: "UK".into(),
                asn: Some("AS812 Rogers".into())
            }
        );
        let log = log.lock().unwrap();
        assert_eq!(log[0], "connect probe.invalid:80");
        assert!(
            log[1].starts_with("GET /json/?fields=x HTTP/1.1"),
            "{}",
            log[1]
        );
        assert!(log[1].contains("Host: probe.invalid"));
    }

    #[test]
    fn socks5_username_password_are_used_and_percent_decoded() {
        let (port, log) = socks_server(true);
        probe_via_proxy(
            &format!("socks5://user:p%40ss@127.0.0.1:{port}"),
            &T,
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(log.lock().unwrap()[0], "auth user:p@ss");
    }

    #[test]
    fn probes_through_an_http_proxy_with_basic_auth() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(String::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            *seen2.lock().unwrap() = read_until_blank(&mut s);
            s.write_all(&http_ok()).unwrap();
        });
        let r = probe_via_proxy(
            &format!("http://u:p@127.0.0.1:{port}"),
            &T,
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(r.country, "UK");
        let req = seen.lock().unwrap().clone();
        assert!(
            req.starts_with("GET http://probe.invalid:80/json/?fields=x HTTP/1.1"),
            "{req}"
        );
        assert!(req.contains("Proxy-Authorization: Basic dTpw"), "{req}"); // base64("u:p")
    }

    #[test]
    fn unsupported_schemes_are_refused_and_never_fall_back_to_a_direct_connection() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let port = l.local_addr().unwrap().port();
        for url in [
            format!("direct://127.0.0.1:{port}"),
            format!("https://127.0.0.1:{port}"),
            "127.0.0.1".to_owned(),
        ] {
            assert!(
                matches!(
                    probe_via_proxy(&url, &T, Duration::from_secs(1)),
                    Err(ProbeError::Unsupported(_))
                ),
                "{url}"
            );
        }
        assert!(l.accept().is_err(), "nothing connected to the listener");
    }

    #[test]
    fn dead_proxy_and_bad_answers_are_errors_not_panics() {
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert!(matches!(
            probe_via_proxy(
                &format!("socks5://127.0.0.1:{closed}"),
                &T,
                Duration::from_millis(300)
            ),
            Err(ProbeError::Failed(_))
        ));
        assert!(parse_response(b"HTTP/1.1 429 Too Many Requests\r\n\r\n{}").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n\r\n{\"status\":\"fail\"}").is_err());
        assert!(parse_response(b"garbage").is_err());
    }

    #[test]
    fn credentials_never_appear_in_error_text() {
        let e = probe_via_proxy(
            "socks5://user:secret@127.0.0.1:1",
            &T,
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(!e.to_string().contains("secret"), "{e}");
        let e = probe_via_proxy("ftp://user:secret@host:1", &T, Duration::from_millis(200))
            .unwrap_err();
        assert!(!e.to_string().contains("secret"), "{e}");
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(b64(b"u:p"), "dTpw");
        assert_eq!(b64(b"ab"), "YWI=");
        assert_eq!(b64(b"a"), "YQ==");
    }
}
