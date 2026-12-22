//! Auto-harvester: pull proxy lists from the operator's paid subscription URL(s) and, as a
//! clearly labelled lab fallback, from free public feeds; classify each IP offline (GeoIP),
//! drop junk and duplicates, check that each proxy really proxies, and save the live ones.
//!
//! Safety rules:
//! * paid sources are tagged `paid`, public ones `public`; the matcher gives `public` proxies
//!   only to lab (sample) accounts and never to real or F4 accounts;
//! * subscription URLs may carry a token: they are never logged in full;
//! * nothing is fetched until the operator turns the fleet ON, "Kiểm tra pool" is pressed or a
//!   background top-up runs, and every fetch is bounded (timeout, size, count).

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use ipplane_domain::proxy_pool::{import_text_with, ProxyEntry};
use serde::{Deserialize, Serialize};

use crate::geo::{CountryLookup, GeoDb};
use crate::local_proxy::{connect_via, Upstream};
use crate::pool_ops::{load_health, load_manifest, save_health, MANIFEST};

/// Free public SOCKS5 lists used only for the lab fallback.
pub const PUBLIC_FEEDS: [&str; 3] = [
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
];

/// `pool/sources.yaml`.
pub const SOURCES: &str = "pool/sources.yaml";

/// Largest answer accepted from one source.
const MAX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sources {
    /// The operator's paid subscription / API URLs (a text list, `ip:port[:user:pass]` or URLs).
    #[serde(default)]
    pub paid: Vec<String>,
    /// Use the free public feeds for lab accounts (default on).
    #[serde(default = "yes")]
    pub public: bool,
    /// Scheme for list lines that carry none (`socks5` or `http`).
    #[serde(default = "socks5")]
    pub scheme: String,
}

fn yes() -> bool {
    true
}

fn socks5() -> String {
    "socks5".to_owned()
}

impl Default for Sources {
    fn default() -> Self {
        Self {
            paid: Vec::new(),
            public: true,
            scheme: socks5(),
        }
    }
}

/// Read `pool/sources.yaml` (defaults when absent).
#[must_use]
pub fn load_sources(root: &Path) -> Sources {
    std::fs::read_to_string(root.join(SOURCES))
        .ok()
        .and_then(|t| serde_yaml::from_str(t.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default()
}

/// Save `pool/sources.yaml`.
///
/// # Errors
/// A message when it cannot be written.
pub fn save_sources(root: &Path, s: &Sources) -> Result<(), String> {
    let f = root.join(SOURCES);
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let body = serde_yaml::to_string(s).map_err(|e| e.to_string())?;
    std::fs::write(
        f,
        format!("# nguồn proxy: paid = URL thuê bao (có thể chứa token, giữ riêng tư)\n{body}"),
    )
    .map_err(|e| e.to_string())
}

/// The URL with its query/credentials hidden, safe to log.
#[must_use]
pub fn mask_url(u: &str) -> String {
    let (scheme, rest) = u.split_once("://").unwrap_or(("", u));
    let host = rest.rsplit_once('@').map_or(rest, |x| x.1);
    let host = host.split(['/', '?']).next().unwrap_or("");
    let path = rest.split_once('/').map_or("", |x| x.1);
    let shown = path.split('?').next().unwrap_or("");
    let more = if rest.contains('?') || rest.contains('@') {
        "/…"
    } else {
        ""
    };
    if scheme.is_empty() {
        format!("{host}/{shown}{more}")
    } else {
        format!("{scheme}://{host}/{shown}{more}")
    }
}

/// Download a text list over http(s): 10 s timeout, 4 MiB cap, no cookies.
///
/// # Errors
/// A message that names the source without its query or credentials.
pub fn fetch_text(url: &str) -> Result<String, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .redirects(3)
        .build();
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("{}: {}", mask_url(url), short(&e.to_string(), url)))?;
    let mut text = String::new();
    std::io::Read::read_to_string(
        &mut std::io::Read::take(resp.into_reader(), MAX_BYTES),
        &mut text,
    )
    .map_err(|e| format!("{}: {e}", mask_url(url)))?;
    Ok(text)
}

fn short(msg: &str, url: &str) -> String {
    // error texts can echo the URL (and its token): always cut it out
    msg.replace(url, &mask_url(url))
}

/// Does `entry` really proxy? A full SOCKS5/HTTP handshake to a public target (nothing is
/// sent beyond the handshake). Returns the time in ms.
#[must_use]
pub fn check_proxy(e: &ProxyEntry, timeout: Duration) -> Option<u32> {
    let up = Upstream::from_url(&e.url, e.ip, e.port).ok()?;
    let t = Instant::now();
    connect_via(&up, "1.1.1.1", 443, timeout).ok()?;
    Some(u32::try_from(t.elapsed().as_millis()).unwrap_or(u32::MAX))
}

/// Check proxies with at most `concurrency` handshakes in flight.
#[must_use]
pub fn check_all(
    entries: &[ProxyEntry],
    concurrency: usize,
    timeout: Duration,
) -> HashMap<String, Option<u32>> {
    let mut out = HashMap::new();
    for chunk in entries.chunks(concurrency.max(1)) {
        let r: Vec<(String, Option<u32>)> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk
                .iter()
                .map(|e| s.spawn(move || (e.id.clone(), check_proxy(e, timeout))))
                .collect();
            hs.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        out.extend(r);
    }
    out
}

/// What one harvest did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HarvestReport {
    pub sources_ok: usize,
    pub sources_failed: Vec<String>,
    pub added: usize,
    pub checked: usize,
    pub alive: usize,
}

/// Knobs of one harvest run.
pub struct Options<'a> {
    /// Offline classifier for list lines without a region.
    pub geo: &'a dyn Fn(IpAddr) -> Option<String>,
    /// Real fetch or a test double.
    pub fetch: &'a dyn Fn(&str) -> Result<String, String>,
    /// Real handshake check or a test double; `None` = dead.
    pub check: &'a (dyn Fn(&ProxyEntry) -> Option<u32> + Sync),
    /// Accept private/loopback addresses (labs and tests only).
    pub allow_private: bool,
    /// At most this many new public proxies are added per run.
    pub max_public: usize,
    /// At most this many proxies are checked per run (new ones first).
    pub max_check: usize,
    pub progress: &'a dyn Fn(&str),
}

fn save_manifest_all(root: &Path, entries: &[ProxyEntry]) -> Result<(), String> {
    #[derive(Serialize)]
    struct Doc<'a> {
        proxies: &'a [ProxyEntry],
    }
    let f = root.join(MANIFEST);
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let body = serde_yaml::to_string(&Doc { proxies: entries }).map_err(|e| e.to_string())?;
    std::fs::write(
        f,
        format!("# manifest proxy chuẩn hóa (có mật khẩu proxy, giữ riêng tư)\n{body}"),
    )
    .map_err(|e| e.to_string())
}

/// Pull, classify, dedupe, check and save. The manifest keeps proxies that were already there.
///
/// # Errors
/// A message when the manifest or health file cannot be read or written.
pub fn harvest(root: &Path, src: &Sources, o: &Options) -> Result<HarvestReport, String> {
    let mut rep = HarvestReport::default();
    let mut all = load_manifest(root)?;
    let mut fresh: Vec<ProxyEntry> = Vec::new();
    let mut public_added = 0usize;
    let mut sources: Vec<(String, &'static str)> =
        src.paid.iter().map(|u| (u.clone(), "paid")).collect();
    if src.public {
        sources.extend(PUBLIC_FEEDS.iter().map(|u| ((*u).to_owned(), "public")));
    }
    for (url, tag) in sources {
        (o.progress)(&format!("Đang lấy proxy từ {}…", mask_url(&url)));
        let text = match (o.fetch)(&url) {
            Ok(t) => t,
            Err(e) => {
                rep.sources_failed.push(e);
                continue;
            }
        };
        rep.sources_ok += 1;
        let r = import_text_with(&text, None, &src.scheme, o.allow_private, Some(o.geo));
        for mut e in r.entries {
            if all.iter().chain(fresh.iter()).any(|x| x.id == e.id) {
                continue;
            }
            if tag == "public" {
                if public_added >= o.max_public {
                    continue;
                }
                public_added += 1;
            }
            e.tags = vec![tag.to_owned()];
            fresh.push(e);
        }
    }
    rep.added = fresh.len();
    all.extend(fresh.iter().cloned());
    save_manifest_all(root, &all)?;
    // check the new ones first, then the oldest saved results
    let health = load_health(root);
    let mut todo: Vec<ProxyEntry> = fresh;
    let known: std::collections::HashSet<String> = todo.iter().map(|e| e.id.clone()).collect();
    let stale: Vec<ProxyEntry> = all
        .iter()
        .filter(|e| !known.contains(&e.id) && !health.contains_key(&e.id))
        .cloned()
        .collect();
    todo.extend(stale);
    todo.truncate(o.max_check);
    (o.progress)(&format!("Đang kiểm tra {} proxy…", todo.len()));
    let mut result: HashMap<String, Option<u32>> = all
        .iter()
        .filter_map(|e| health.get(&e.id).map(|ms| (e.id.clone(), Some(*ms))))
        .collect();
    let check = o.check;
    for chunk in todo.chunks(8) {
        let r: Vec<(String, Option<u32>)> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk
                .iter()
                .map(|e| s.spawn(move || (e.id.clone(), check(e))))
                .collect();
            hs.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        result.extend(r);
    }
    rep.checked = todo.len();
    rep.alive = result.values().filter(|v| v.is_some()).count();
    save_health(root, &result)?;
    Ok(rep)
}

/// Offline region lookup from the loaded GeoIP database: `GB` becomes `UK`; unknown or
/// unsupported countries give `None` (the importer then drops the line).
#[must_use]
pub fn region_lookup(db: &GeoDb) -> impl Fn(IpAddr) -> Option<String> + '_ {
    move |ip| db.country(ip).map(|c| crate::geo::normalize(&c))
}

/// Live proxies per region for real and for lab accounts: `(paid_or_manual, public)`.
#[must_use]
pub fn live_by_region(root: &Path) -> HashMap<String, (usize, usize)> {
    let alive = load_health(root);
    let mut m: HashMap<String, (usize, usize)> = HashMap::new();
    for e in load_manifest(root).unwrap_or_default() {
        if alive.contains_key(&e.id) {
            let c = m.entry(e.region.clone()).or_default();
            if e.is_public() {
                c.1 += 1;
            } else {
                c.0 += 1;
            }
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts<'a>(
        geo: &'a dyn Fn(IpAddr) -> Option<String>,
        fetch: &'a dyn Fn(&str) -> Result<String, String>,
        check: &'a (dyn Fn(&ProxyEntry) -> Option<u32> + Sync),
    ) -> Options<'a> {
        Options {
            geo,
            fetch,
            check,
            allow_private: false,
            max_public: 100,
            max_check: 500,
            progress: &|_| {},
        }
    }

    fn geo(ip: IpAddr) -> Option<String> {
        match ip.to_string().rsplit('.').next()? {
            "1" | "2" | "3" => Some("US".into()),
            "9" => Some("UK".into()),
            "50" => Some("DE".into()),
            _ => None,
        }
    }

    #[test]
    fn urls_are_masked_and_fetch_errors_never_echo_the_token() {
        assert_eq!(
            mask_url("https://sub.example/api/list?token=SECRET&x=1"),
            "https://sub.example/api/list/…"
        );
        assert!(!mask_url("https://user:pw@sub.example/a").contains("pw"));
        assert!(!short(
            "failed https://s.example/x?token=SECRET",
            "https://s.example/x?token=SECRET"
        )
        .contains("SECRET"));
    }

    #[test]
    fn harvest_tags_sources_classifies_offline_drops_junk_and_keeps_only_live_proxies_in_health() {
        let d = tempfile::tempdir().unwrap();
        let src = Sources {
            paid: vec!["https://paid.example/list?token=T".into()],
            public: true,
            scheme: "socks5".into(),
        };
        let fetch = |u: &str| -> Result<String, String> {
            if u.contains("paid.example") {
                Ok(
                    "203.0.113.1:1080:u:p\n203.0.113.9:1080:u:p\n10.0.0.1:1080\n203.0.113.50:80\n"
                        .into(),
                )
            } else if u.contains("TheSpeedX") {
                Ok("203.0.113.2:1080\n203.0.113.3:1080\n203.0.113.1:1080:u:p\n".into())
            } else {
                Err("timeout".into())
            }
        };
        let check = |e: &ProxyEntry| (e.ip.to_string() != "203.0.113.3").then_some(12);
        let o = opts(&geo, &fetch, &check);
        let r = harvest(d.path(), &src, &o).unwrap();
        assert_eq!(r.sources_ok, 2);
        assert_eq!(
            r.sources_failed.len(),
            2,
            "two public feeds failed, harvest went on"
        );
        let m = load_manifest(d.path()).unwrap();
        let tag = |ip: &str| {
            m.iter()
                .find(|e| e.ip.to_string() == ip)
                .map(|e| e.tags.clone())
        };
        assert_eq!(
            tag("203.0.113.1"),
            Some(vec!["paid".to_owned()]),
            "the paid copy wins, the same endpoint is not duplicated"
        );
        assert_eq!(tag("203.0.113.9"), Some(vec!["paid".to_owned()]));
        assert_eq!(tag("203.0.113.2"), Some(vec!["public".to_owned()]));
        assert!(
            m.iter()
                .all(|e| e.ip.to_string() != "10.0.0.1" && e.ip.to_string() != "203.0.113.50"),
            "private and unsupported-region IPs are dropped"
        );
        let by_region = live_by_region(d.path());
        assert_eq!(
            by_region["US"],
            (1, 1),
            "one live paid + one live public in the US ({m:?})"
        );
        assert_eq!(by_region["UK"], (1, 0));
        assert_eq!(r.checked, 4);
        assert_eq!(r.alive, 3);
    }

    #[test]
    fn public_additions_are_capped_and_a_second_run_does_not_recheck_known_live_proxies() {
        let d = tempfile::tempdir().unwrap();
        let src = Sources {
            paid: vec![],
            public: true,
            scheme: "socks5".into(),
        };
        let feed: String = (1..=3).map(|i| format!("203.0.113.{i}:80\n")).collect();
        let fetch = |u: &str| -> Result<String, String> {
            if u.contains("TheSpeedX") {
                Ok(feed.clone())
            } else {
                Err("x".into())
            }
        };
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let check = |_: &ProxyEntry| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(5)
        };
        let mut o = opts(&geo, &fetch, &check);
        o.max_public = 2;
        let r = harvest(d.path(), &src, &o).unwrap();
        assert_eq!((r.added, r.checked), (2, 2));
        let r2 = harvest(d.path(), &src, &o).unwrap();
        // the cap is per run: the third proxy arrives now and only it is checked
        assert_eq!(
            (r2.added, r2.checked),
            (1, 1),
            "known live proxies are not re-checked"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 3);
        let r3 = harvest(d.path(), &src, &o).unwrap();
        assert_eq!((r3.added, r3.checked), (0, 0));
    }

    #[test]
    fn sources_file_round_trips_and_defaults_to_public_only() {
        let d = tempfile::tempdir().unwrap();
        let s = load_sources(d.path());
        assert!(s.paid.is_empty() && s.public && s.scheme == "socks5");
        let n = Sources {
            paid: vec!["https://a.example/l?t=1".into()],
            public: false,
            scheme: "http".into(),
        };
        save_sources(d.path(), &n).unwrap();
        assert_eq!(load_sources(d.path()), n);
    }

    #[test]
    fn check_proxy_is_a_real_handshake_through_the_proxy() {
        // a fake SOCKS5 server that accepts the handshake: alive; a closed port: dead
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut s, _) = l.accept().unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).unwrap();
            s.write_all(&[5, 0]).unwrap();
            let mut r = [0u8; 10];
            s.read_exact(&mut r).unwrap();
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        let mk = |p: u16| ProxyEntry {
            id: "x".into(),
            region: "US".into(),
            url: format!("socks5://127.0.0.1:{p}"),
            ip: "127.0.0.1".parse().unwrap(),
            port: p,
            priority: 1,
            tags: vec![],
        };
        assert!(check_proxy(&mk(port), Duration::from_secs(3)).is_some());
        let closed = {
            let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            t.local_addr().unwrap().port()
        };
        assert!(check_proxy(&mk(closed), Duration::from_millis(500)).is_none());
    }
}
