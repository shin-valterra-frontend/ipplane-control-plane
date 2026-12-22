//! Geo pools on disk and their GeoIP cross-checks.
//!
//! Pools live in the `geo_pools:` section of `accounts.yaml` (or the accounts file chosen with
//! `--accounts-file`) and/or in `docs/proxy_pools.yaml`. A file without the section loads as no
//! pools, so every pre-existing `accounts.yaml` keeps working unchanged.
//!
//! Blocking problems come from [`ipplane_domain::geo_pools::validate_pools`]; GeoIP findings here
//! are warnings only (they block solely under `strict_geo: true`, decided by the caller).

use std::path::{Path, PathBuf};

use ipplane_domain::geo_pools::{parse_pools, validate_pools, GeoPool, PoolIssue, Severity};
use ipplane_domain::killswitch::redact_proxy_url;

use crate::geo::{db_banner, CityDb, CountryLookup, GeoDb};

/// File with extra pools next to the accounts file's folder (`docs/` under the root).
pub const POOLS_FILE: &str = "docs/proxy_pools.yaml";

/// Pools from the accounts file and `docs/proxy_pools.yaml`, in that order.
///
/// # Errors
/// A message naming the file whose YAML is malformed.
pub fn load_pools(root: &Path, accounts_file: Option<&Path>) -> Result<Vec<GeoPool>, String> {
    let acc: PathBuf =
        accounts_file.map_or_else(|| root.join("docs/accounts.yaml"), Path::to_path_buf);
    let mut out = Vec::new();
    for f in [acc, root.join(POOLS_FILE)] {
        if !f.exists() {
            continue;
        }
        let text = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        out.extend(parse_pools(&text).map_err(|e| format!("{}: {e}", f.display()))?);
    }
    Ok(out)
}

/// Accounts that name a pool (`pool: <pool_id>`): the pool must exist (BLOCK), the account's IP
/// (IP literal or explicit `resolved_ip`, never DNS) must lie inside the pool's CIDRs (BLOCK),
/// and the account's region should match the pool's country (WARN).
#[must_use]
pub fn account_findings(
    pools: &[GeoPool],
    accounts: &[ipplane_domain::accounts_loader::Account],
) -> Vec<PoolIssue> {
    use ipplane_domain::geo_pools::{Cidr, PoolProxy};
    let mut out = Vec::new();
    for a in accounts {
        let Some(pid) = a.pool.as_deref() else {
            continue;
        };
        let tag = format!("{} ▸ {pid}", a.id.0);
        let mut add = |sev: Severity, m: String| {
            out.push(PoolIssue {
                pool_id: tag.clone(),
                severity: sev,
                message: m,
            });
        };
        let Some(p) = pools.iter().find(|p| p.pool_id == pid) else {
            add(
                Severity::Block,
                format!("tài khoản {} trỏ tới pool `{pid}` không tồn tại", a.id.0),
            );
            continue;
        };
        let ip = PoolProxy {
            proxy: a.proxy_url.clone(),
            resolved_ip: a.resolved_ip.clone(),
        }
        .ip();
        let cidrs: Vec<Cidr> = p.cidrs.iter().filter_map(|c| Cidr::parse(c).ok()).collect();
        match ip {
            Some(ip) if !cidrs.is_empty() && !cidrs.iter().any(|c| c.contains(ip)) => add(
                Severity::Block,
                format!("IP {ip} của tài khoản {} nằm ngoài mọi CIDR của pool", a.id.0),
            ),
            None if !cidrs.is_empty() => add(
                Severity::Block,
                format!("tài khoản {} chưa có IP (thiếu resolved_ip) nên không kiểm tra được CIDR của pool", a.id.0),
            ),
            _ => {}
        }
        if crate::geo::normalize(&p.country) != a.region.code() {
            add(
                Severity::Warn,
                format!(
                    "region {} của tài khoản khác country {} của pool",
                    a.region.code(),
                    p.country
                ),
            );
        }
    }
    out
}

/// GeoIP cross-check of every pool proxy: a different country, subdivision or city than declared
/// is a warning. With no databases there is nothing to compare, so no finding is produced.
#[must_use]
pub fn geo_findings(pools: &[GeoPool], country: &GeoDb, city: &CityDb) -> Vec<PoolIssue> {
    let mut out = Vec::new();
    for p in pools {
        for px in &p.proxies {
            let Some(ip) = px.ip() else { continue };
            let shown = redact_proxy_url(&px.proxy);
            let mut warn = |m: String| {
                out.push(PoolIssue {
                    pool_id: p.pool_id.clone(),
                    severity: Severity::Warn,
                    message: m,
                });
            };
            if let Some(info) = city.lookup(ip) {
                if info.country != p.country {
                    warn(format!(
                        "{shown} ({ip}): khai {} nhưng GeoIP thấy {}",
                        p.country, info.country
                    ));
                    continue;
                }
                if let (Some(want), Some(got)) = (&p.subdivision, &info.subdivision) {
                    if want != got {
                        warn(format!(
                            "{shown} ({ip}): khai {want} nhưng GeoIP thấy {got}"
                        ));
                    }
                }
                if let (Some(want), Some(got)) = (&p.city, &info.city) {
                    if !want.eq_ignore_ascii_case(got) {
                        warn(format!(
                            "{shown} ({ip}): khai city {want} nhưng GeoIP thấy {got}"
                        ));
                    }
                }
            } else if let Some(c) = country.country(ip) {
                if c != p.country {
                    warn(format!(
                        "{shown} ({ip}): khai {} nhưng GeoIP thấy {c}",
                        p.country
                    ));
                }
            }
        }
    }
    out
}

/// Full text report: DB banner, hierarchy tree, then BLOCK / WARN lines.
#[must_use]
pub fn render_report(pools: &[GeoPool], issues: &[PoolIssue], banner: &str) -> String {
    let mut s = format!("GEO DB: {banner}\n");
    if banner == "missing" {
        s.push_str("GEO: Chưa có DB GeoIP (GeoLite2-Country.mmdb cạnh policy.toml, trạng thái: missing); bỏ qua kiểm tra quốc gia\n");
    }
    s.push_str(&ipplane_domain::geo_pools::render_tree(pools));
    for i in issues {
        let tag = if i.severity == Severity::Block {
            "BLOCK"
        } else {
            "WARN "
        };
        s.push_str(&format!("{tag} {}: {}\n", i.pool_id, i.message));
    }
    s
}

/// Validate + GeoIP-check everything under `root`; returns the pools, all issues and the banner.
///
/// # Errors
/// A message when a pools file cannot be read or parsed.
pub fn check(
    root: &Path,
    accounts_file: Option<&Path>,
) -> Result<(Vec<GeoPool>, Vec<PoolIssue>, &'static str), String> {
    let pools = load_pools(root, accounts_file)?;
    let country = GeoDb::load_from_root(root);
    let city = CityDb::load_from_root(root);
    let mut issues = validate_pools(&pools);
    issues.extend(geo_findings(&pools, &country, &city));
    let acc_file: PathBuf =
        accounts_file.map_or_else(|| root.join("docs/accounts.yaml"), Path::to_path_buf);
    if let Ok(accs) = ipplane_domain::accounts_loader::load_accounts(&acc_file) {
        issues.extend(account_findings(&pools, &accs));
    }
    Ok((pools, issues, db_banner(&country, &city)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo::testdb;

    const YAML: &str = "accounts: []\ngeo_pools:\n  - pool_id: us-ca-la\n    country: US\n    subdivision: US-CA\n    city: Los Angeles\n    cidrs: [\"107.225.72.0/22\"]\n    proxies:\n      - proxy: \"http://u:pw@107.225.73.142:8080\"\n  - pool_id: us-ny\n    country: US\n    subdivision: US-NY\n    city: New York\n    proxies:\n      - proxy: \"http://107.225.73.5:8080\"\n";

    fn dir_with(city: bool, country: bool) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("docs")).unwrap();
        std::fs::write(d.path().join("docs/accounts.yaml"), YAML).unwrap();
        if city {
            std::fs::write(
                d.path().join(crate::geo::CITY_DB_FILE),
                testdb::build_city(&[([107, 225, 73, 0], 24, "US", "CA", "Los Angeles")]),
            )
            .unwrap();
        }
        if country {
            std::fs::write(
                d.path().join(crate::geo::DB_FILE),
                testdb::build(&[([107, 225, 73, 0], 24, "US")]),
            )
            .unwrap();
        }
        d
    }

    #[test]
    fn no_database_means_no_geo_findings_and_a_missing_banner() {
        let d = dir_with(false, false);
        let (pools, issues, banner) = check(d.path(), None).unwrap();
        assert_eq!(pools.len(), 2);
        assert!(issues.is_empty(), "{issues:?}");
        assert_eq!(banner, "missing");
        assert!(render_report(&pools, &issues, banner).contains("trạng thái: missing"));
    }

    #[test]
    fn country_only_db_reports_loaded_country_and_matches() {
        let d = dir_with(false, true);
        let (_, issues, banner) = check(d.path(), None).unwrap();
        assert_eq!(banner, "loaded (Country)");
        assert!(issues.is_empty());
    }

    #[test]
    fn city_db_warns_on_subdivision_and_city_mismatch_without_blocking() {
        let d = dir_with(true, true);
        let (pools, issues, banner) = check(d.path(), None).unwrap();
        assert_eq!(banner, "loaded (Country+City)");
        // us-ca-la matches; us-ny proxy sits in US-CA / Los Angeles on the db
        assert_eq!(issues.len(), 2, "{issues:?}");
        assert!(issues
            .iter()
            .all(|i| i.severity == Severity::Warn && i.pool_id == "us-ny"));
        let rep = render_report(&pools, &issues, banner);
        assert!(rep.contains("US-NY") && !rep.contains("pw@"));
    }

    #[test]
    fn extra_pools_file_is_merged_and_duplicates_block() {
        let d = dir_with(false, false);
        std::fs::write(
            d.path().join(POOLS_FILE),
            "geo_pools:\n  - {pool_id: us-ny, country: US}\n",
        )
        .unwrap();
        let (pools, issues, _) = check(d.path(), None).unwrap();
        assert_eq!(pools.len(), 3);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Block && i.message.contains("trùng")));
    }

    #[test]
    fn old_accounts_file_without_geo_pools_loads_fine() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("docs")).unwrap();
        std::fs::write(
            d.path().join("docs/accounts.yaml"),
            include_str!("../../../docs/accounts.yaml"),
        )
        .unwrap();
        assert!(load_pools(d.path(), None).unwrap().is_empty());
    }

    #[test]
    fn shipped_presets_are_valid_iso_and_have_unique_ids() {
        let mut all = Vec::new();
        for f in [
            include_str!("../../../presets/us.yaml"),
            include_str!("../../../presets/ca.yaml"),
            include_str!("../../../presets/gb.yaml"),
            include_str!("../../../presets/jp.yaml"),
            include_str!("../../../presets/kr.yaml"),
            include_str!("../../../presets/sg.yaml"),
        ] {
            all.extend(parse_pools(f).unwrap());
        }
        assert!(all.len() >= 20);
        assert_eq!(validate_pools(&all), vec![]);
    }

    #[test]
    fn account_pool_link_checks_existence_cidr_and_region() {
        let pools = parse_pools(
            "geo_pools:\n  - {pool_id: us-la, country: US, cidrs: [\"107.225.72.0/22\"]}\n",
        )
        .unwrap();
        let y = "accounts:\n  - {id: ok, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h.example:1\", resolved_ip: \"107.225.73.1\", pool: us-la}\n  - {id: out, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://107.225.99.1:1\", pool: us-la}\n  - {id: noip, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h2.example:1\", pool: us-la}\n  - {id: ghost, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://107.225.73.2:1\", pool: nope}\n  - {id: uk, region: Uk, locked_region: true, asn: 1, proxy_url: \"socks5://107.225.73.3:1\", pool: us-la}\n  - {id: free, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://1.1.1.1:1\"}\n";
        let accs = ipplane_domain::accounts_loader::parse_accounts(y).unwrap();
        let f = account_findings(&pools, &accs);
        let blocks: Vec<&str> = f
            .iter()
            .filter(|i| i.severity == Severity::Block)
            .map(|i| i.pool_id.as_str())
            .collect();
        assert_eq!(blocks, ["out ▸ us-la", "noip ▸ us-la", "ghost ▸ nope"]);
        assert!(f
            .iter()
            .any(|i| i.severity == Severity::Warn && i.pool_id.starts_with("uk")));
        assert!(!f
            .iter()
            .any(|i| i.pool_id.starts_with("ok") || i.pool_id.starts_with("free")));
    }
}
