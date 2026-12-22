//! Geo hierarchy for proxy pools: Country (ISO 3166-1 alpha-2) > Subdivision (ISO 3166-2) >
//! City > ASN / pool. Pure data and validation, no I/O, no DNS.
//!
//! Safety rules kept here:
//! * a host-name proxy is accepted only with an explicit `resolved_ip` (never resolved implicitly);
//! * errors that make a pool unusable are `Block`, everything advisory is `Warn`;
//! * proxy credentials never appear in a message (`redact_proxy_url`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::killswitch::{proxy_authority, redact_proxy_url};

/// One proxy inside a pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolProxy {
    pub proxy: String,
    /// Explicit IP of a host-name `proxy`, written by the operator for audit.
    #[serde(default)]
    pub resolved_ip: Option<String>,
}

/// A group of proxies sharing a place on the geo hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoPool {
    pub pool_id: String,
    pub country: String,
    #[serde(default)]
    pub subdivision: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub asn: Option<u32>,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub proxies: Vec<PoolProxy>,
}

#[derive(Deserialize)]
struct PoolsDoc {
    #[serde(default)]
    geo_pools: Vec<GeoPool>,
}

/// Read the `geo_pools` section of an `accounts.yaml` / `proxy_pools.yaml` document. A document
/// without the section (every pre-existing file) gives an empty list.
///
/// # Errors
/// The YAML error text when the document is malformed.
pub fn parse_pools(text: &str) -> Result<Vec<GeoPool>, String> {
    let t = text.trim_start_matches('\u{feff}');
    serde_yaml::from_str::<PoolsDoc>(t)
        .map(|d| d.geo_pools)
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// The pool cannot be used until fixed.
    Block,
    /// Advisory only.
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolIssue {
    pub pool_id: String,
    pub severity: Severity,
    pub message: String,
}

const COUNTRIES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW";

/// Whether `code` is an ISO 3166-1 alpha-2 country code (upper case).
#[must_use]
pub fn is_country(code: &str) -> bool {
    code.len() == 2 && COUNTRIES.split(' ').any(|c| c == code)
}

/// Every ISO 3166-1 alpha-2 code, for a country dropdown.
#[must_use]
pub fn countries() -> Vec<&'static str> {
    COUNTRIES.split(' ').collect()
}

/// ISO 3166-2 subdivision suffixes known offline for the countries the fleet uses.
/// `None` means "no table for this country" (any well-formed code is accepted with a warning).
#[must_use]
pub fn subdivisions(country: &str) -> Option<Vec<String>> {
    let list: &str = match country {
        "US" => "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY DC AS GU MP PR UM VI",
        "CA" => "AB BC MB NB NL NS NT NU ON PE QC SK YT",
        "GB" => "ENG SCT WLS NIR",
        "JP" => "01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47",
        "KR" => "11 26 27 28 29 30 31 41 42 43 44 45 46 47 48 49 50",
        "SG" => "01 02 03 04 05",
        _ => return None,
    };
    Some(list.split(' ').map(|s| format!("{country}-{s}")).collect())
}

/// An IPv4/IPv6 network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parse `a.b.c.d/len` or `v6/len`.
    ///
    /// # Errors
    /// A message when the text is not a network.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (ip, len) = s.trim().split_once('/').ok_or("thiếu /độ-dài")?;
        let net: IpAddr = ip.parse().map_err(|_| format!("`{ip}` không phải IP"))?;
        let prefix: u8 = len.parse().map_err(|_| format!("`{len}` không phải số"))?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("độ dài /{prefix} vượt quá /{max}"));
        }
        Ok(Self { net, prefix })
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net.to_canonical(), ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

impl PoolProxy {
    /// The proxy's IP: the URL host when it is an IP literal, else the explicit `resolved_ip`.
    /// A host name without a valid `resolved_ip` gives `None` (never resolved implicitly).
    #[must_use]
    pub fn ip(&self) -> Option<IpAddr> {
        if let Some(a) = proxy_authority(&self.proxy) {
            if let Some((host, _)) = a.rsplit_once(':') {
                if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
                    return Some(ip);
                }
            }
        }
        self.resolved_ip.as_deref()?.trim().parse().ok()
    }
}

fn issue(p: &GeoPool, severity: Severity, message: String) -> PoolIssue {
    PoolIssue {
        pool_id: p.pool_id.clone(),
        severity,
        message,
    }
}

/// Validate every pool, in this order: id, ISO codes, CIDR syntax, proxy URL syntax, proxy IP,
/// IP inside the declared CIDRs. GeoIP cross-checks happen elsewhere (warnings only).
#[must_use]
pub fn validate_pools(pools: &[GeoPool]) -> Vec<PoolIssue> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for p in pools {
        if p.pool_id.trim().is_empty() {
            out.push(issue(p, Severity::Block, "pool_id trống".into()));
        } else if !seen.insert(p.pool_id.clone()) {
            out.push(issue(p, Severity::Block, "pool_id trùng".into()));
        }
        if !is_country(&p.country) {
            out.push(issue(
                p,
                Severity::Block,
                format!("country `{}` không phải ISO 3166-1 alpha-2", p.country),
            ));
        }
        if let Some(sub) = &p.subdivision {
            let in_country = sub
                .strip_prefix(p.country.as_str())
                .is_some_and(|r| r.starts_with('-') && r.len() > 1);
            if !in_country {
                out.push(issue(
                    p,
                    Severity::Block,
                    format!("subdivision `{sub}` không thuộc country {}", p.country),
                ));
            } else if let Some(known) = subdivisions(&p.country) {
                if !known.contains(sub) {
                    out.push(issue(
                        p,
                        Severity::Block,
                        format!(
                            "subdivision `{sub}` không có trong ISO 3166-2:{}",
                            p.country
                        ),
                    ));
                }
            } else {
                out.push(issue(
                    p,
                    Severity::Warn,
                    format!(
                        "chưa có bảng ISO 3166-2 offline cho {}; không kiểm tra `{sub}`",
                        p.country
                    ),
                ));
            }
        }
        if p.city.as_deref().is_some_and(|c| c.trim().is_empty()) {
            out.push(issue(p, Severity::Block, "city để trống".into()));
        }
        // city-states have no subdivision level
        if p.city.is_some()
            && p.subdivision.is_none()
            && !["SG", "HK", "MO", "MC", "VA"].contains(&p.country.as_str())
        {
            out.push(issue(
                p,
                Severity::Warn,
                "có city nhưng không có subdivision".into(),
            ));
        }
        let mut cidrs = Vec::new();
        for c in &p.cidrs {
            match Cidr::parse(c) {
                Ok(n) => cidrs.push(n),
                Err(e) => out.push(issue(p, Severity::Block, format!("CIDR `{c}`: {e}"))),
            }
        }
        for px in &p.proxies {
            let shown = redact_proxy_url(&px.proxy);
            if proxy_authority(&px.proxy)
                .and_then(|a| a.rsplit_once(':'))
                .is_none_or(|(h, port)| h.is_empty() || port.parse::<u16>().is_err())
            {
                out.push(issue(
                    p,
                    Severity::Block,
                    format!("proxy `{shown}`: URL phải có dạng scheme://host:port"),
                ));
                continue;
            }
            let Some(ip) = px.ip() else {
                out.push(issue(
                    p,
                    Severity::Block,
                    format!("proxy `{shown}`: host là tên miền, thiếu resolved_ip hợp lệ"),
                ));
                continue;
            };
            if !cidrs.is_empty() && !cidrs.iter().any(|c| c.contains(ip)) {
                out.push(issue(
                    p,
                    Severity::Block,
                    format!("proxy `{shown}` ({ip}) nằm ngoài mọi CIDR của pool"),
                ));
            }
        }
    }
    out
}

/// One city in the hierarchy tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CityNode {
    pub city: String,
    pub pools: usize,
    pub proxies: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubNode {
    pub subdivision: String,
    pub cities: Vec<CityNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryNode {
    pub country: String,
    pub subdivisions: Vec<SubNode>,
}

/// Group pools by country > subdivision > city (`-` when a level is not declared), sorted.
#[must_use]
pub fn tree(pools: &[GeoPool]) -> Vec<CountryNode> {
    type Cities<'a> = BTreeMap<&'a str, (usize, usize)>;
    type Subs<'a> = BTreeMap<&'a str, Cities<'a>>;
    let mut m: BTreeMap<&str, Subs<'_>> = BTreeMap::new();
    for p in pools {
        let e = m
            .entry(p.country.as_str())
            .or_default()
            .entry(p.subdivision.as_deref().unwrap_or("-"))
            .or_default()
            .entry(p.city.as_deref().unwrap_or("-"))
            .or_default();
        e.0 += 1;
        e.1 += p.proxies.len();
    }
    m.into_iter()
        .map(|(country, subs)| CountryNode {
            country: country.to_owned(),
            subdivisions: subs
                .into_iter()
                .map(|(sub, cities)| SubNode {
                    subdivision: sub.to_owned(),
                    cities: cities
                        .into_iter()
                        .map(|(city, (pools, proxies))| CityNode {
                            city: city.to_owned(),
                            pools,
                            proxies,
                        })
                        .collect(),
                })
                .collect(),
        })
        .collect()
}

/// Text rendering of [`tree`], one line per node.
#[must_use]
pub fn render_tree(pools: &[GeoPool]) -> String {
    let mut s = String::new();
    for c in tree(pools) {
        s.push_str(&format!("{}\n", c.country));
        for sub in &c.subdivisions {
            s.push_str(&format!("  {}\n", sub.subdivision));
            for city in &sub.cities {
                s.push_str(&format!(
                    "    {}  ({} pool, {} proxy)\n",
                    city.city, city.pools, city.proxies
                ));
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(id: &str, country: &str, sub: Option<&str>) -> GeoPool {
        GeoPool {
            pool_id: id.into(),
            country: country.into(),
            subdivision: sub.map(str::to_owned),
            city: None,
            asn: None,
            cidrs: vec![],
            proxies: vec![],
        }
    }

    fn px(url: &str, ip: Option<&str>) -> PoolProxy {
        PoolProxy {
            proxy: url.into(),
            resolved_ip: ip.map(str::to_owned),
        }
    }

    fn blocks(v: &[PoolIssue]) -> Vec<&str> {
        v.iter()
            .filter(|i| i.severity == Severity::Block)
            .map(|i| i.message.as_str())
            .collect()
    }

    #[test]
    fn file_without_geo_pools_loads_as_empty() {
        assert!(parse_pools("accounts:\n  - {id: a}\n").unwrap().is_empty());
        let y = "geo_pools:\n  - pool_id: us-ca\n    country: US\n    subdivision: US-CA\n    cidrs: [\"107.225.72.0/22\"]\n    proxies:\n      - proxy: \"http://107.225.73.142:8080\"\n";
        let p = parse_pools(y).unwrap();
        assert_eq!(
            p[0].proxies[0].ip(),
            Some("107.225.73.142".parse().unwrap())
        );
        assert!(validate_pools(&p).is_empty());
    }

    #[test]
    fn country_and_subdivision_must_be_iso_and_belong_together() {
        assert!(is_country("US") && is_country("SG") && !is_country("UK") && !is_country("us"));
        let v = validate_pools(&[
            pool("a", "UK", None),
            pool("b", "US", Some("CA-ON")),
            pool("c", "US", Some("US-ZZ")),
            pool("d", "CA", Some("CA-ON")),
            pool("e", "GB", Some("GB-SCT")),
            pool("f", "JP", Some("JP-13")),
            pool("g", "KR", Some("KR-11")),
            pool("h", "SG", None),
        ]);
        let b = blocks(&v);
        assert_eq!(b.len(), 3, "{b:?}");
        assert!(b[0].contains("`UK`") && b[1].contains("CA-ON") && b[2].contains("US-ZZ"));
    }

    #[test]
    fn country_without_a_table_warns_but_does_not_block() {
        let v = validate_pools(&[pool("a", "DE", Some("DE-BE"))]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].severity, Severity::Warn);
    }

    #[test]
    fn pool_ids_are_unique() {
        let v = validate_pools(&[pool("x", "US", None), pool("x", "CA", None)]);
        assert_eq!(blocks(&v), ["pool_id trùng"]);
    }

    #[test]
    fn hostname_needs_resolved_ip_and_never_resolves_implicitly() {
        let mut p = pool("a", "US", None);
        p.proxies = vec![
            px("http://h.example:8080", None),
            px("http://h.example:8080", Some("nope")),
            px("http://h.example:8080", Some("198.51.100.7")),
            px("http://198.51.100.8:8080", None),
            px("http://[2001:db8::1]:8080", None),
        ];
        let b = validate_pools(&[p]);
        assert_eq!(blocks(&b).len(), 2, "{b:?}");
    }

    #[test]
    fn ip_outside_declared_cidrs_blocks() {
        let mut p = pool("a", "US", None);
        p.cidrs = vec!["107.225.72.0/22".into(), "2001:db8::/32".into()];
        p.proxies = vec![
            px("http://107.225.73.142:8080", None),
            px("http://107.225.76.1:8080", None),
            px("http://[2001:db8::5]:8080", None),
        ];
        let b = validate_pools(&[p]);
        assert_eq!(blocks(&b).len(), 1);
        assert!(b[0].message.contains("107.225.76.1"));
    }

    #[test]
    fn bad_cidr_and_bad_proxy_url_block_and_credentials_stay_hidden() {
        let mut p = pool("a", "US", None);
        p.cidrs = vec!["10.0.0.0/33".into(), "x".into()];
        p.proxies = vec![
            px("user:secret@1.2.3.4", None),
            px("http://u:pw@1.2.3.4", None),
        ];
        let v = validate_pools(&[p]);
        assert_eq!(blocks(&v).len(), 4, "{v:?}");
        assert!(v
            .iter()
            .all(|i| !i.message.contains("secret") && !i.message.contains(":pw@")));
    }

    #[test]
    fn tree_groups_and_counts() {
        let mut a = pool("a", "US", Some("US-CA"));
        a.city = Some("Los Angeles".into());
        a.proxies = vec![px("http://1.1.1.1:1", None), px("http://1.1.1.2:1", None)];
        let mut b = a.clone();
        b.pool_id = "b".into();
        let c = pool("c", "SG", None);
        let t = tree(&[a, b, c]);
        assert_eq!(t[0].country, "SG");
        assert_eq!(t[1].subdivisions[0].cities[0].pools, 2);
        assert_eq!(t[1].subdivisions[0].cities[0].proxies, 4);
        assert!(render_tree(&[pool("c", "SG", None)]).contains("SG\n  -\n    -  (1 pool, 0 proxy)"));
    }
}
