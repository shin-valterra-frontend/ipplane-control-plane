//! Raw proxy lists to a canonical manifest, and the pure auto-match of proxies to accounts.
//!
//! Nothing here does I/O or DNS. Safety rules:
//! * only IP literals are accepted (a host name is rejected, never resolved);
//! * non-routable addresses (private, loopback, link-local, CGNAT, ULA incl. Tailscale) are
//!   rejected unless the operator overrides;
//! * a proxy is never given to two accounts; a locked (F4) account is never re-matched;
//! * a sticky binding whose proxy died is never swapped silently: it needs confirmation.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::accounts_loader::{Account, Region};

/// One proxy in the canonical manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEntry {
    /// Stable id derived from scheme + ip + port + user.
    pub id: String,
    /// `US`, `UK`, `CA`, `SG`, `JP`, `KR`.
    pub region: String,
    /// `scheme://[user:pass@]ip:port` (credentials are never shown in reports).
    pub url: String,
    pub ip: IpAddr,
    pub port: u16,
    /// Lower wins when several proxies fit.
    #[serde(default)]
    pub priority: u32,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct ImportReport {
    pub entries: Vec<ProxyEntry>,
    pub rejected: Vec<Rejected>,
    /// Lines dropped because the same scheme+ip+port+user was already seen.
    pub duplicates: usize,
}

/// Whether an address is worth using as a public proxy (see module docs).
#[must_use]
pub fn is_routable(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1])))
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 incl. Tailscale fd7a:115c:a1e0::/48
                || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

struct Parsed {
    scheme: String,
    ip: IpAddr,
    port: u16,
    auth: Option<(String, String)>,
}

fn pct(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '@' | ':' | '/' | '?' | '#' | '%' | ' ' => format!("%{:02X}", c as u32),
            _ => c.to_string(),
        })
        .collect()
}

fn host_ip(h: &str) -> Result<IpAddr, String> {
    h.trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .map_err(|_| format!("`{h}` không phải IP (không tự tra DNS)"))
}

fn parse_proxy(text: &str, default_scheme: &str) -> Result<Parsed, String> {
    if let Some((scheme, rest)) = text.split_once("://") {
        if !["socks5", "socks5h", "socks4", "http", "https"].contains(&scheme) {
            return Err(format!("scheme `{scheme}` không hỗ trợ"));
        }
        let (auth, hostport) = match rest.rsplit_once('@') {
            Some((a, h)) => (Some(a), h),
            None => (None, rest),
        };
        let hostport = hostport.split(['/', '?']).next().unwrap_or(hostport);
        let (host, port) = hostport.rsplit_once(':').ok_or("thiếu :port")?;
        let auth = match auth {
            Some(a) => {
                let (u, p) = a.split_once(':').ok_or("thiếu :mật-khẩu trong user:pass")?;
                Some((u.to_owned(), p.to_owned()))
            }
            None => None,
        };
        return Ok(Parsed {
            scheme: scheme.to_owned(),
            ip: host_ip(host)?,
            port: port.parse().map_err(|_| "port không hợp lệ")?,
            auth,
        });
    }
    // bare forms: ip:port, ip:port:user:pass, [v6]:port, [v6]:port:user:pass
    let (host, rest) = if let Some(r) = text.strip_prefix('[') {
        let (h, tail) = r.split_once(']').ok_or("thiếu ']'")?;
        (
            h.to_owned(),
            tail.strip_prefix(':').ok_or("thiếu :port")?.to_owned(),
        )
    } else {
        let (h, t) = text.split_once(':').ok_or("thiếu :port")?;
        (h.to_owned(), t.to_owned())
    };
    let parts: Vec<&str> = rest.splitn(3, ':').collect();
    let port: u16 = parts[0].parse().map_err(|_| "port không hợp lệ")?;
    let auth = match parts.len() {
        1 => None,
        3 => Some((parts[1].to_owned(), parts[2].to_owned())),
        _ => return Err("dạng phải là ip:port hoặc ip:port:user:pass".into()),
    };
    Ok(Parsed {
        scheme: default_scheme.to_owned(),
        ip: host_ip(&host)?,
        port,
        auth,
    })
}

fn fnv(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Parse a raw proxy list. `default_region` is used for lines without a region column
/// (`UK 1.2.3.4:80`, `UK,1.2.3.4:80`). Lines starting with `#` and blank lines are skipped.
#[must_use]
pub fn import_text(
    text: &str,
    default_region: Option<&str>,
    default_scheme: &str,
    allow_private: bool,
) -> ImportReport {
    import_text_with(text, default_region, default_scheme, allow_private, None)
}

/// Like [`import_text`], and when a line has no region and none is given, `region_of` (an offline
/// GeoIP lookup, never a network call) names it; IPs outside the six supported regions are
/// dropped. Without `region_of` such lines are rejected.
#[must_use]
pub fn import_text_with(
    text: &str,
    default_region: Option<&str>,
    default_scheme: &str,
    allow_private: bool,
    region_of: Option<&dyn Fn(IpAddr) -> Option<String>>,
) -> ImportReport {
    let mut rep = ImportReport::default();
    let mut seen: HashSet<String> = HashSet::new();
    for (i, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line_no = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut region = default_region.map(str::to_owned);
        let mut body = line;
        if let Some((l, r)) = line.split_once(|c: char| c == ',' || c.is_whitespace()) {
            if l.len() == 2 && l.chars().all(|c| c.is_ascii_alphabetic()) && !r.trim().is_empty() {
                region = Some(l.to_owned());
                body = r.trim();
            }
        }
        let reject = |rep: &mut ImportReport, reason: String| {
            rep.rejected.push(Rejected {
                line: line_no,
                reason,
            });
        };
        let p = match parse_proxy(body, default_scheme) {
            Ok(p) => p,
            Err(e) => {
                reject(&mut rep, e);
                continue;
            }
        };
        let region = region
            .as_deref()
            .or(None)
            .map(str::to_owned)
            .or_else(|| region_of.and_then(|f| f(p.ip)));
        let Some(region) = region.as_deref().and_then(Region::from_code) else {
            reject(&mut rep, "thiếu hoặc sai vùng (US/UK/CA/SG/JP/KR)".into());
            continue;
        };
        if !allow_private && !is_routable(p.ip) {
            reject(
                &mut rep,
                format!(
                    "{} không định tuyến công khai (riêng/loopback/CGNAT/ULA)",
                    p.ip
                ),
            );
            continue;
        }
        let user = p.auth.as_ref().map_or("", |a| a.0.as_str());
        let key = format!("{}|{}|{}|{}", p.scheme, p.ip, p.port, user);
        if !seen.insert(key.clone()) {
            rep.duplicates += 1;
            continue;
        }
        let creds = p
            .auth
            .as_ref()
            .map_or(String::new(), |(u, pw)| format!("{}:{}@", pct(u), pct(pw)));
        let host = if p.ip.is_ipv6() {
            format!("[{}]", p.ip)
        } else {
            p.ip.to_string()
        };
        rep.entries.push(ProxyEntry {
            id: format!("px-{}-{:08x}", region.code().to_lowercase(), fnv(&key)),
            region: region.code().to_owned(),
            url: format!("{}://{creds}{host}:{}", p.scheme, p.port),
            ip: p.ip,
            port: p.port,
            priority: 100,
            tags: vec![],
        });
    }
    rep
}

impl ProxyEntry {
    /// From a free public feed: usable only for lab (sample) accounts, never for real ones.
    #[must_use]
    pub fn is_public(&self) -> bool {
        self.tags.iter().any(|t| t == "public")
    }
}

/// What the matcher decided for one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchAction {
    /// Give the account this proxy.
    Assign { proxy_id: String },
    /// The account already has a live sticky proxy: nothing changes.
    KeepSticky,
    /// Left alone, with the reason (sample, parked, locked F4 region, already has an IP).
    Skip(String),
    /// No live, unused proxy of the account's region.
    NoProxy,
    /// Its sticky proxy is dead; a replacement exists but the operator must confirm first.
    NeedsConfirm { old: String, proxy_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchRow {
    pub account: String,
    pub region: String,
    pub action: MatchAction,
}

/// Plan the matching. `alive` maps proxy id to latency in ms (absent = dead/unknown).
/// `sticky` maps account id to the proxy id bound earlier. `has_ip` says whether an account
/// already has a usable lane IP. `used` lists IPs already held by accounts that keep them.
#[must_use]
pub fn plan_match(
    accounts: &[Account],
    proxies: &[ProxyEntry],
    alive: &HashMap<String, u32>,
    sticky: &HashMap<String, String>,
    has_ip: &dyn Fn(&Account) -> bool,
    lab: bool,
) -> Vec<MatchRow> {
    let mut taken: HashSet<String> = HashSet::new();
    // proxies already bound to a live sticky account, or whose IP an account already uses
    for (acc, pid) in sticky {
        if alive.contains_key(pid) && accounts.iter().any(|a| &a.id.0 == acc) {
            taken.insert(pid.clone());
        }
    }
    let ips_in_use: HashSet<IpAddr> = accounts
        .iter()
        .filter(|a| !a.sample)
        .filter_map(account_ip)
        .collect();
    let mut rows = Vec::new();
    for a in accounts {
        let region = a.region.code().to_owned();
        let row = |action| MatchRow {
            account: a.id.0.clone(),
            region: region.clone(),
            action,
        };
        if a.sample && !lab {
            rows.push(row(MatchAction::Skip(
                "mẫu (chỉ chạy ở chế độ thử nghiệm)".into(),
            )));
            continue;
        }
        if a.locked_region {
            rows.push(row(MatchAction::Skip(
                "khóa vùng (F4): không bao giờ tự đổi".into(),
            )));
            continue;
        }
        let old = sticky.get(&a.id.0);
        let old_alive = old.is_some_and(|p| alive.contains_key(p));
        if old_alive {
            rows.push(row(MatchAction::KeepSticky));
            continue;
        }
        // lab (sample) accounts carry fake placeholder IPs, so they always want a proxy
        if old.is_none() && !a.sample && has_ip(a) {
            rows.push(row(MatchAction::Skip("đã có IP hợp lệ".into())));
            continue;
        }
        let mut cands: Vec<&ProxyEntry> = proxies
            .iter()
            .filter(|p| p.region == region)
            // free public proxies only ever serve lab accounts; real accounts never get one
            .filter(|p| p.is_public() == a.sample)
            .filter(|p| alive.contains_key(&p.id))
            .filter(|p| !taken.contains(&p.id) && !ips_in_use.contains(&p.ip))
            .collect();
        cands.sort_by_key(|p| (p.priority, alive[&p.id], p.id.clone()));
        let Some(best) = cands.first() else {
            rows.push(row(MatchAction::NoProxy));
            continue;
        };
        taken.insert(best.id.clone());
        rows.push(row(match old {
            Some(o) => MatchAction::NeedsConfirm {
                old: o.clone(),
                proxy_id: best.id.clone(),
            },
            None => MatchAction::Assign {
                proxy_id: best.id.clone(),
            },
        }));
    }
    rows
}

/// The IP an account's lane would use: an IP-literal host, else the explicit `resolved_ip`.
#[must_use]
pub fn account_ip(a: &Account) -> Option<IpAddr> {
    crate::geo_pools::PoolProxy {
        proxy: a.proxy_url.clone(),
        resolved_ip: a.resolved_ip.clone(),
    }
    .ip()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts_loader::parse_accounts;

    #[test]
    fn imports_every_format_and_rejects_hostnames_and_private_ips() {
        let t = "# list\n203.0.113.5:8080\n203.0.113.6:1080:bob:p@ss\nsocks5://u:p@203.0.113.7:1080\n[2001:db8::9]:8080\nsocks5://[2001:db8::a]:1080\nexample.com:80\n10.0.0.5:80\n100.64.1.2:80\n[fd7a:115c:a1e0::1]:80\nhttp://203.0.113.5:8080\nftp://203.0.113.9:21\n203.0.113.8:99999\n";
        let r = import_text(t, Some("us"), "http", false);
        let urls: Vec<&str> = r.entries.iter().map(|e| e.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "http://203.0.113.5:8080",
                "http://bob:p%40ss@203.0.113.6:1080",
                "socks5://u:p@203.0.113.7:1080",
                "http://[2001:db8::9]:8080",
                "socks5://[2001:db8::a]:1080",
            ]
        );
        assert_eq!(r.duplicates, 1, "same scheme+ip+port+user is one proxy");
        let why: Vec<&str> = r.rejected.iter().map(|x| x.reason.as_str()).collect();
        assert!(why.iter().any(|w| w.contains("không phải IP")));
        assert_eq!(
            why.iter()
                .filter(|w| w.contains("không định tuyến"))
                .count(),
            3
        );
        assert!(why.iter().any(|w| w.contains("scheme")));
        assert!(why.iter().any(|w| w.contains("port")));
    }

    #[test]
    fn region_column_and_private_override() {
        let r = import_text(
            "UK 203.0.113.1:80\nGB,203.0.113.2:80\nmars 203.0.113.3:80\n10.1.1.1:80\n",
            None,
            "http",
            true,
        );
        assert_eq!(r.entries.len(), 2, "{:?}", r.rejected);
        assert!(r.entries.iter().all(|e| e.region == "UK"));
        assert_eq!(
            r.rejected.len(),
            2,
            "unknown region and a line with no region"
        );
    }

    #[test]
    fn ids_are_stable_and_unique_per_credential() {
        let a = import_text(
            "203.0.113.1:80:u1:p\n203.0.113.1:80:u2:p\n",
            Some("US"),
            "http",
            false,
        );
        let b = import_text("203.0.113.1:80:u1:p\n", Some("US"), "http", false);
        assert_eq!(a.entries.len(), 2);
        assert_ne!(a.entries[0].id, a.entries[1].id);
        assert_eq!(a.entries[0].id, b.entries[0].id);
    }

    fn accs(y: &str) -> Vec<Account> {
        parse_accounts(y).unwrap()
    }

    fn pool(region: &str, ips: &[(&str, u32)]) -> (Vec<ProxyEntry>, HashMap<String, u32>) {
        let t: String = ips.iter().map(|(i, _)| format!("{i}:80\n")).collect();
        let r = import_text(&t, Some(region), "http", false);
        let alive = r
            .entries
            .iter()
            .zip(ips)
            .map(|(e, (_, ms))| (e.id.clone(), *ms))
            .collect();
        (r.entries, alive)
    }

    const Y: &str = "accounts:\n  - {id: us1, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h1.example:1\"}\n  - {id: us2, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h2.example:1\"}\n  - {id: us3, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h3.example:1\"}\n  - {id: uk1, region: Uk, locked_region: true, asn: 1, proxy_url: \"socks5://h4.example:1\"}\n  - {id: demo, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h5.example:1\", sample: true}\n  - {id: ca1, region: Ca, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.200:1\"}\n";

    #[test]
    fn matches_by_region_best_latency_first_without_sharing_and_skips_locked_and_samples() {
        let a = accs(Y);
        let (mut px, mut alive) = pool("US", &[("203.0.113.10", 80), ("203.0.113.11", 20)]);
        let (uk, uka) = pool("UK", &[("203.0.113.50", 5)]);
        px.extend(uk);
        alive.extend(uka);
        let has_ip = |x: &Account| account_ip(x).is_some();
        let rows = plan_match(&a, &px, &alive, &HashMap::new(), &has_ip, true);
        let get = |id: &str| {
            rows.iter()
                .find(|r| r.account == id)
                .unwrap()
                .action
                .clone()
        };
        let id_of = |ip: &str| {
            px.iter()
                .find(|p| p.ip.to_string() == ip)
                .unwrap()
                .id
                .clone()
        };
        assert_eq!(
            get("us1"),
            MatchAction::Assign {
                proxy_id: id_of("203.0.113.11")
            }
        );
        assert_eq!(
            get("us2"),
            MatchAction::Assign {
                proxy_id: id_of("203.0.113.10")
            }
        );
        assert_eq!(get("us3"), MatchAction::NoProxy, "only two live US proxies");
        assert!(matches!(get("uk1"), MatchAction::Skip(ref s) if s.contains("F4")));
        assert_eq!(
            get("demo"),
            MatchAction::NoProxy,
            "a lab account never takes a non-public proxy"
        );
        assert!(matches!(get("ca1"), MatchAction::Skip(ref s) if s.contains("đã có IP")));
    }

    #[test]
    fn public_proxies_serve_only_lab_accounts_and_lab_accounts_only_get_public_ones() {
        let a = accs(Y);
        let (mut px, mut alive) = pool("US", &[("203.0.113.10", 10), ("203.0.113.11", 20)]);
        px[0].tags = vec!["public".into()];
        alive.insert(px[0].id.clone(), 10);
        let has_ip = |x: &Account| account_ip(x).is_some();
        let rows = plan_match(&a, &px, &alive, &HashMap::new(), &has_ip, true);
        let get = |id: &str| {
            rows.iter()
                .find(|r| r.account == id)
                .unwrap()
                .action
                .clone()
        };
        assert_eq!(
            get("demo"),
            MatchAction::Assign {
                proxy_id: px[0].id.clone()
            },
            "lab gets the public proxy"
        );
        assert_eq!(
            get("us1"),
            MatchAction::Assign {
                proxy_id: px[1].id.clone()
            },
            "real gets the paid one"
        );
        assert_eq!(
            get("us2"),
            MatchAction::NoProxy,
            "the public proxy is never given to a real account"
        );
        assert!(
            matches!(get("uk1"), MatchAction::Skip(ref s) if s.contains("F4")),
            "F4 is never matched"
        );
    }

    #[test]
    fn untagged_lines_get_their_region_from_the_offline_lookup() {
        let geo = |ip: IpAddr| match ip.to_string().as_str() {
            "203.0.113.1" => Some("US".to_owned()),
            "203.0.113.2" => Some("DE".to_owned()),
            _ => None,
        };
        let r = import_text_with(
            "203.0.113.1:80\n203.0.113.2:80\n203.0.113.3:80\nUK 203.0.113.4:80\n",
            None,
            "socks5",
            false,
            Some(&geo),
        );
        let regions: Vec<(&str, String)> = r
            .entries
            .iter()
            .map(|e| (e.region.as_str(), e.ip.to_string()))
            .collect();
        assert_eq!(
            regions,
            [
                ("US", "203.0.113.1".to_owned()),
                ("UK", "203.0.113.4".to_owned())
            ]
        );
        assert_eq!(
            r.rejected.len(),
            2,
            "unsupported region (DE) and unknown IP are dropped"
        );
    }

    #[test]
    fn dead_proxies_are_never_matched_and_a_dead_sticky_needs_confirmation() {
        let a = accs(Y);
        let (px, mut alive) = pool("US", &[("203.0.113.10", 10), ("203.0.113.11", 10)]);
        let dead = px[0].id.clone();
        alive.remove(&dead);
        let mut sticky = HashMap::new();
        sticky.insert("us1".to_owned(), dead.clone());
        let has_ip = |x: &Account| account_ip(x).is_some();
        let rows = plan_match(&a, &px, &alive, &sticky, &has_ip, false);
        let us1 = &rows[0];
        assert_eq!(
            us1.action,
            MatchAction::NeedsConfirm {
                old: dead,
                proxy_id: px[1].id.clone()
            }
        );
        // the live replacement is reserved, so us2 cannot take it
        assert_eq!(rows[1].action, MatchAction::NoProxy);
        // a live sticky is simply kept
        let mut st = HashMap::new();
        st.insert("us1".to_owned(), px[1].id.clone());
        let rows = plan_match(&a, &px, &alive, &st, &has_ip, false);
        assert_eq!(rows[0].action, MatchAction::KeepSticky);
    }
}
