//! Disk side of the proxy pool: canonical manifest, TCP health, sticky bindings, auto-match
//! (preview then apply, with `.bak` backups, audit and rollback), the DNS cache and preflight.
//!
//! Layout under the data root (`C:\ProgramData\IppLane` on Windows):
//! `pool/manifest.yaml`, `state/health.json`, `state/matches.json`, `logs/match-audit.jsonl`,
//! `cache/dns.json`, and `docs/accounts.yaml.<ts>.bak` / `docs/accounts.yaml.bak` next to the
//! accounts file.
//!
//! Safety: proxy URLs carry credentials, so every report masks them; the only network traffic
//! here is a plain TCP connect to the proxy endpoint (no credentials are sent) and, when the
//! operator allows it, an explicit logged DNS lookup.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ipplane_domain::accounts_loader::{load_accounts, Account};
use ipplane_domain::killswitch::redact_proxy_url;
use ipplane_domain::proxy_pool::{
    account_ip, import_text, plan_match, ImportReport, MatchAction, MatchRow, ProxyEntry,
};
use serde::{Deserialize, Serialize};

use crate::accounts_edit::{apply_edit, EditRequest};

pub const MANIFEST: &str = "pool/manifest.yaml";
pub const HEALTH: &str = "state/health.json";
pub const MATCHES: &str = "state/matches.json";
pub const AUDIT: &str = "logs/match-audit.jsonl";
pub const DNS_CACHE: &str = "cache/dns.json";

fn io(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn write_text(file: &Path, text: &str) -> Result<(), String> {
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d).map_err(io)?;
    }
    let tmp = file.with_extension("tmp");
    std::fs::write(&tmp, text.as_bytes()).map_err(io)?;
    std::fs::rename(&tmp, file).map_err(io)
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

// ------------------------------------------------------------------ manifest

#[derive(Serialize, Deserialize, Default)]
struct ManifestDoc {
    #[serde(default)]
    proxies: Vec<ProxyEntry>,
}

/// The canonical manifest (empty when it does not exist yet).
///
/// # Errors
/// A message when the file exists but is not valid YAML.
pub fn load_manifest(root: &Path) -> Result<Vec<ProxyEntry>, String> {
    let f = root.join(MANIFEST);
    if !f.exists() {
        return Ok(Vec::new());
    }
    let t = std::fs::read_to_string(&f).map_err(io)?;
    serde_yaml::from_str::<ManifestDoc>(t.trim_start_matches('\u{feff}'))
        .map(|d| d.proxies)
        .map_err(|e| format!("{}: {e}", f.display()))
}

fn save_manifest(root: &Path, entries: &[ProxyEntry]) -> Result<(), String> {
    let body = serde_yaml::to_string(&ManifestDoc {
        proxies: entries.to_vec(),
    })
    .map_err(io)?;
    write_text(
        &root.join(MANIFEST),
        &format!("# manifest proxy chuẩn hóa do `ipplane pool import` tạo; chứa mật khẩu proxy, giữ riêng tư\n{body}"),
    )
}

/// Import a raw list into the manifest (existing proxies stay; new ones are added; duplicates
/// by scheme+ip+port+user are dropped). Returns the report and how many entries were added.
///
/// # Errors
/// A message when the manifest cannot be read or written.
pub fn import_into_manifest(
    root: &Path,
    text: &str,
    region: Option<&str>,
    scheme: &str,
    allow_private: bool,
) -> Result<(ImportReport, usize), String> {
    let rep = import_text(text, region, scheme, allow_private);
    let mut all = load_manifest(root)?;
    let mut added = 0;
    for e in &rep.entries {
        if all.iter().any(|x| x.id == e.id) {
            continue;
        }
        all.push(e.clone());
        added += 1;
    }
    if added > 0 {
        save_manifest(root, &all)?;
    }
    Ok((rep, added))
}

// -------------------------------------------------------------------- health

/// TCP connect time to `ip:port` in ms, `None` when it does not connect in `timeout`.
#[must_use]
pub fn probe_tcp(ip: IpAddr, port: u16, timeout: Duration) -> Option<u32> {
    let t = Instant::now();
    TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout).ok()?;
    Some(u32::try_from(t.elapsed().as_millis()).unwrap_or(u32::MAX))
}

/// Probe every proxy with at most `concurrency` connects in flight.
#[must_use]
pub fn probe_all(
    entries: &[ProxyEntry],
    concurrency: usize,
    timeout: Duration,
) -> HashMap<String, Option<u32>> {
    let mut out = HashMap::new();
    for chunk in entries.chunks(concurrency.max(1)) {
        let results: Vec<(String, Option<u32>)> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk
                .iter()
                .map(|e| s.spawn(move || (e.id.clone(), probe_tcp(e.ip, e.port, timeout))))
                .collect();
            hs.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        out.extend(results);
    }
    out
}

#[derive(Serialize, Deserialize, Default)]
struct HealthDoc {
    ts_ms: u64,
    /// proxy id to latency ms; absent or null = dead
    alive: HashMap<String, Option<u32>>,
}

/// Save a probe round.
///
/// # Errors
/// A message when the file cannot be written.
pub fn save_health(root: &Path, res: &HashMap<String, Option<u32>>) -> Result<(), String> {
    let d = HealthDoc {
        ts_ms: now_ms(),
        alive: res.clone(),
    };
    write_text(
        &root.join(HEALTH),
        &serde_json::to_string_pretty(&d).map_err(io)?,
    )
}

/// Last saved probe round: id to latency for the live ones.
#[must_use]
pub fn load_health(root: &Path) -> HashMap<String, u32> {
    std::fs::read_to_string(root.join(HEALTH))
        .ok()
        .and_then(|t| serde_json::from_str::<HealthDoc>(&t).ok())
        .map(|d| {
            d.alive
                .into_iter()
                .filter_map(|(k, v)| v.map(|ms| (k, ms)))
                .collect()
        })
        .unwrap_or_default()
}

// ------------------------------------------------------------------ sticky

/// account id to bound proxy id.
#[must_use]
pub fn load_sticky(root: &Path) -> HashMap<String, String> {
    #[derive(Deserialize)]
    struct B {
        proxy_id: String,
    }
    std::fs::read_to_string(root.join(MATCHES))
        .ok()
        .and_then(|t| serde_json::from_str::<HashMap<String, B>>(&t).ok())
        .map(|m| m.into_iter().map(|(k, v)| (k, v.proxy_id)).collect())
        .unwrap_or_default()
}

fn save_sticky(root: &Path, m: &HashMap<String, (String, IpAddr)>) -> Result<(), String> {
    let v: serde_json::Map<String, serde_json::Value> = m
        .iter()
        .map(|(k, (pid, ip))| {
            (
                k.clone(),
                serde_json::json!({ "proxy_id": pid, "resolved_ip": ip.to_string(), "ts_ms": now_ms() }),
            )
        })
        .collect();
    write_text(
        &root.join(MATCHES),
        &serde_json::to_string_pretty(&v).map_err(io)?,
    )
}

// ------------------------------------------------------------------- match

/// One account's outcome, credentials masked, for reports.
#[derive(Debug, Clone)]
pub struct MatchLine {
    pub row: MatchRow,
    /// Masked URL of the proxy that would be assigned.
    pub proxy: Option<String>,
}

fn has_ip(a: &Account) -> bool {
    account_ip(a).is_some()
}

/// Accounts, manifest and the per-account decisions.
pub type MatchPlan = (Vec<Account>, Vec<ProxyEntry>, Vec<MatchLine>);

/// Compute the match for the accounts file; nothing is written.
///
/// # Errors
/// A message when the accounts file or manifest cannot be read.
pub fn plan(
    root: &Path,
    accounts_file: &Path,
    alive: &HashMap<String, u32>,
    lab: bool,
) -> Result<MatchPlan, String> {
    let accounts =
        load_accounts(accounts_file).map_err(|e| format!("{}: {e}", accounts_file.display()))?;
    let proxies = load_manifest(root)?;
    let rows = plan_match(&accounts, &proxies, alive, &load_sticky(root), &has_ip, lab);
    let lines =
        rows.into_iter()
            .map(|row| {
                let pid = match &row.action {
                    MatchAction::Assign { proxy_id }
                    | MatchAction::NeedsConfirm { proxy_id, .. } => Some(proxy_id.as_str()),
                    _ => None,
                };
                let proxy = pid.and_then(|p| {
                    proxies
                        .iter()
                        .find(|e| e.id == p)
                        .map(|e| redact_proxy_url(&e.url))
                });
                MatchLine { row, proxy }
            })
            .collect();
    Ok((accounts, proxies, lines))
}

/// Result of applying a plan.
#[derive(Debug)]
pub struct Applied {
    pub changed: Vec<String>,
    pub backup: PathBuf,
}

/// Copy `file` to `<file>.<ts>.bak` and `<file>.bak` (the latest, for one-key rollback).
///
/// # Errors
/// A message when the copy fails.
pub fn backup_bak(file: &Path, ts: u64) -> Result<PathBuf, String> {
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("accounts.yaml");
    let stamped = file.with_file_name(format!("{name}.{ts}.bak"));
    std::fs::copy(file, &stamped).map_err(io)?;
    std::fs::copy(file, file.with_file_name(format!("{name}.bak"))).map_err(io)?;
    Ok(stamped)
}

/// Restore the latest `.bak` over the accounts file.
///
/// # Errors
/// A message when there is no backup or it cannot be restored.
pub fn rollback_bak(file: &Path) -> Result<(), String> {
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("accounts.yaml");
    let bak = file.with_file_name(format!("{name}.bak"));
    if !bak.exists() {
        return Err(format!("không có {}", bak.display()));
    }
    let t = std::fs::read_to_string(&bak).map_err(io)?;
    write_text(file, t.trim_start_matches('\u{feff}'))
}

/// Apply the `Assign` rows (and the `NeedsConfirm` rows when `rematch`): edit only those
/// accounts' `proxy_url`, back up first, record sticky bindings and an audit line.
///
/// # Errors
/// A message when nothing can be applied or the file cannot be edited or written.
pub fn apply(
    root: &Path,
    accounts_file: &Path,
    lines: &[MatchLine],
    proxies: &[ProxyEntry],
    rematch: bool,
) -> Result<Applied, String> {
    let todo: Vec<(&MatchLine, &ProxyEntry)> = lines
        .iter()
        .filter_map(|l| {
            let pid = match &l.row.action {
                MatchAction::Assign { proxy_id } => proxy_id,
                MatchAction::NeedsConfirm { proxy_id, .. } if rematch => proxy_id,
                _ => return None,
            };
            proxies.iter().find(|p| &p.id == pid).map(|p| (l, p))
        })
        .collect();
    if todo.is_empty() {
        return Err("không có tài khoản nào cần ghi".into());
    }
    let mut text = std::fs::read_to_string(accounts_file).map_err(io)?;
    text = text.trim_start_matches('\u{feff}').to_owned();
    for (l, p) in &todo {
        text = apply_edit(
            &text,
            &EditRequest {
                id: l.row.account.clone(),
                proxy_url: Some(p.url.clone()),
                region: None,
                resolved_ip: None,
                confirm_locked: false,
            },
        )
        .map_err(|e| format!("{}: {e}", l.row.account))?;
    }
    let ts = now_ms();
    let backup = backup_bak(accounts_file, ts)?;
    write_text(accounts_file, &text)?;
    let mut sticky: HashMap<String, (String, IpAddr)> = {
        let old = load_sticky(root);
        old.into_iter()
            .filter_map(|(k, v)| {
                proxies
                    .iter()
                    .find(|p| p.id == v)
                    .map(|p| (k, (v.clone(), p.ip)))
            })
            .collect()
    };
    let mut changed = Vec::new();
    for (l, p) in &todo {
        sticky.insert(l.row.account.clone(), (p.id.clone(), p.ip));
        changed.push(l.row.account.clone());
    }
    save_sticky(root, &sticky)?;
    audit(
        root,
        &serde_json::json!({
            "ts_ms": ts, "action": "pool.match.apply", "file": accounts_file.display().to_string(),
            "backup": backup.display().to_string(),
            "assigned": todo.iter().map(|(l, p)| serde_json::json!({ "account": l.row.account, "proxy_id": p.id })).collect::<Vec<_>>(),
        }),
    )?;
    Ok(Applied { changed, backup })
}

/// Append one JSON line to `logs/match-audit.jsonl` (no proxy URLs, no credentials).
///
/// # Errors
/// A message when the log cannot be written.
pub fn audit(root: &Path, line: &serde_json::Value) -> Result<(), String> {
    use std::io::Write;
    let f = root.join(AUDIT);
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d).map_err(io)?;
    }
    let mut h = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(f)
        .map_err(io)?;
    writeln!(h, "{line}").map_err(io)
}

// ----------------------------------------------------------------------- DNS

#[derive(Serialize, Deserialize, Clone)]
struct DnsEntry {
    ip: String,
    ts_ms: u64,
    ttl_secs: u64,
}

/// File-backed DNS cache: an explicit, logged resolver. A name that resolves to several
/// distinct addresses returns `None` (fail-closed), and a cached IP is pinned until its TTL
/// ends so a changing answer cannot move a lane mid-session.
pub struct DnsCache {
    file: PathBuf,
    ttl_secs: u64,
}

impl DnsCache {
    #[must_use]
    pub fn new(root: &Path, ttl_secs: u64) -> Self {
        Self {
            file: root.join(DNS_CACHE),
            ttl_secs,
        }
    }

    fn load(&self) -> HashMap<String, DnsEntry> {
        std::fs::read_to_string(&self.file)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    /// Resolve `host:port` through the cache; `lookup` is the real resolver (injectable).
    pub fn resolve(
        &self,
        host: &str,
        port: u16,
        now_ms: u64,
        lookup: &dyn Fn(&str, u16) -> Option<IpAddr>,
    ) -> Option<IpAddr> {
        let key = format!("{host}:{port}");
        let mut m = self.load();
        if let Some(e) = m.get(&key) {
            if now_ms.saturating_sub(e.ts_ms) < e.ttl_secs * 1000 {
                // an empty ip is a remembered failure: do not hammer DNS for a name that fails
                return e.ip.parse().ok();
            }
        }
        let ip = lookup(host, port);
        eprintln!("INFO dns resolve {key} -> {ip:?} (tra DNS, ghi cache)");
        m.insert(
            key,
            DnsEntry {
                ip: ip.map_or_else(String::new, |i| i.to_string()),
                ts_ms: now_ms,
                // a failure is remembered for a minute, a success for the TTL (pinned)
                ttl_secs: if ip.is_some() { self.ttl_secs } else { 60 },
            },
        );
        if let Ok(t) = serde_json::to_string_pretty(&m) {
            let _ = write_text(&self.file, &t);
        }
        ip
    }
}

/// The system resolver as a plain function (used under [`DnsCache::resolve`]).
#[must_use]
pub fn system_lookup(host: &str, port: u16) -> Option<IpAddr> {
    crate::cli::system_resolver(host, port)
}

#[allow(dead_code)]
fn _assert_to_socket_addrs() -> impl ToSocketAddrs {
    ("localhost", 0)
}

// ------------------------------------------------------------------ preflight

/// Everything a preflight reports, as JSON for scripts and the GUI.
///
/// # Errors
/// A message when the configuration cannot be loaded.
pub fn preflight_json(
    root: &Path,
    accounts_file: Option<&Path>,
    resolve: &dyn Fn(&str, u16) -> Option<IpAddr>,
    partial: bool,
    lab: bool,
) -> Result<serde_json::Value, String> {
    use crate::cli::load_fleet_config_from;
    use crate::fleet::{FleetPlan, PlanState};
    use crate::geo::{CityDb, GeoDb};
    let cfg = load_fleet_config_from(root, accounts_file, resolve)?;
    let mut plan = if lab {
        FleetPlan::build_lab(&cfg)
    } else {
        FleetPlan::build(&cfg)
    }
    .map_err(|e| e.to_string())?;
    let blocking_before: Vec<(String, String)> =
        plan.issues().into_iter().map(|(a, m)| (a.0, m)).collect();
    if partial {
        plan.exclude_unsafe();
    }
    let count =
        |f: &dyn Fn(&PlanState) -> bool| plan.entries.iter().filter(|e| f(&e.state)).count();
    let active = count(&|s| *s == PlanState::Active);
    let excluded = count(&|s| matches!(s, PlanState::Excluded(_)));
    let samples = count(&|s| *s == PlanState::Sample);
    let country = GeoDb::load_from_root(root);
    let city = CityDb::load_from_root(root);
    let banner = crate::geo::db_banner(&country, &city);
    let strict = cfg.policy.strict_geo;
    let manifest = load_manifest(root).unwrap_or_default();
    let health = load_health(root);
    let geo_blocks = strict && banner == "missing";
    let can_run = !plan.active().is_empty() && plan.issues().is_empty() && !geo_blocks;
    Ok(serde_json::json!({
        "ok": can_run && excluded == 0,
        "canRun": can_run,
        "partial": partial,
        "accounts": { "active": active, "excluded": excluded, "sample": samples },
        "blocking": blocking_before.iter().map(|(a, m)| serde_json::json!({ "account": a, "reason": m })).collect::<Vec<_>>(),
        "excluded": plan.entries.iter().filter_map(|e| match &e.state {
            PlanState::Excluded(r) => Some(serde_json::json!({ "account": e.id.0, "reason": r, "hardBlocked": e.lane.is_some() })),
            _ => None,
        }).collect::<Vec<_>>(),
        "geoip": {
            "status": banner,
            "expected": root.join(crate::geo::DB_FILE).display().to_string(),
            "strict": strict,
            "blocks": geo_blocks,
        },
        "pool": {
            "proxies": manifest.len(),
            "alive": manifest.iter().filter(|p| health.contains_key(&p.id)).count(),
        },
    }))
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const ACC: &str = "accounts:\n  - {id: us1, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h1.example:1\"}\n  - {id: us2, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://h2.example:1\"}\n  - {id: uk1, region: Uk, locked_region: true, asn: 1, proxy_url: \"socks5://203.0.113.77:1\"}\n";

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("docs")).unwrap();
        let f = d.path().join("docs/accounts.yaml");
        std::fs::write(&f, ACC).unwrap();
        (d, f)
    }

    #[test]
    fn import_writes_a_canonical_manifest_without_duplicates_across_runs() {
        let (d, _) = setup();
        let (r, added) = import_into_manifest(
            d.path(),
            "203.0.113.5:80:u:p\n10.0.0.1:80\n",
            Some("US"),
            "http",
            false,
        )
        .unwrap();
        assert_eq!((added, r.rejected.len()), (1, 1));
        let (_, again) =
            import_into_manifest(d.path(), "203.0.113.5:80:u:p\n", Some("US"), "http", false)
                .unwrap();
        assert_eq!(again, 0);
        assert_eq!(load_manifest(d.path()).unwrap().len(), 1);
    }

    #[test]
    fn health_probe_marks_a_listening_port_alive_and_a_closed_one_dead() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let closed = {
            let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            t.local_addr().unwrap().port()
        };
        let mk = |p: u16, i: &str| ProxyEntry {
            id: i.into(),
            region: "US".into(),
            url: format!("http://127.0.0.1:{p}"),
            ip: "127.0.0.1".parse().unwrap(),
            port: p,
            priority: 1,
            tags: vec![],
        };
        let r = probe_all(
            &[mk(port, "up"), mk(closed, "down")],
            8,
            Duration::from_millis(500),
        );
        assert!(r["up"].is_some());
        assert!(r["down"].is_none());
    }

    #[test]
    fn match_preview_then_apply_backs_up_audits_pins_and_rolls_back() {
        let (d, f) = setup();
        import_into_manifest(
            d.path(),
            "203.0.113.10:80:u:secret\n203.0.113.11:80\n",
            Some("US"),
            "http",
            false,
        )
        .unwrap();
        let man = load_manifest(d.path()).unwrap();
        let alive: HashMap<String, u32> = man.iter().map(|p| (p.id.clone(), 10)).collect();
        let (_, proxies, lines) = plan(d.path(), &f, &alive, false).unwrap();
        // preview never touches the file and never prints the password
        assert_eq!(std::fs::read_to_string(&f).unwrap(), ACC);
        assert!(lines
            .iter()
            .all(|l| l.proxy.as_deref().is_none_or(|p| !p.contains("secret"))));
        let assigned: Vec<&str> = lines
            .iter()
            .filter(|l| matches!(l.row.action, MatchAction::Assign { .. }))
            .map(|l| l.row.account.as_str())
            .collect();
        assert_eq!(assigned, ["us1", "us2"]);
        let ap = apply(d.path(), &f, &lines, &proxies, false).unwrap();
        assert_eq!(ap.changed, ["us1", "us2"]);
        let after = std::fs::read_to_string(&f).unwrap();
        assert!(after.contains("203.0.113.10:80") && after.contains("203.0.113.11:80"));
        assert!(
            after.contains("203.0.113.77"),
            "the locked UK account is untouched"
        );
        let sticky = load_sticky(d.path());
        assert_eq!(sticky.len(), 2);
        let audit = std::fs::read_to_string(d.path().join(AUDIT)).unwrap();
        assert!(audit.contains("pool.match.apply") && !audit.contains("secret"));
        // a second plan keeps the live sticky bindings and changes nothing
        let (_, _, again) = plan(d.path(), &f, &alive, false).unwrap();
        assert!(again
            .iter()
            .filter(|l| l.row.account.starts_with("us"))
            .all(|l| l.row.action == MatchAction::KeepSticky));
        // rollback restores the exact original and the result loads and validates again
        rollback_bak(&f).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), ACC);
        assert!(load_accounts(&f).is_ok());
    }

    #[test]
    fn dead_sticky_is_not_swapped_without_rematch() {
        let (d, f) = setup();
        import_into_manifest(
            d.path(),
            "203.0.113.10:80\n203.0.113.11:80\n203.0.113.12:80\n",
            Some("US"),
            "http",
            false,
        )
        .unwrap();
        let man = load_manifest(d.path()).unwrap();
        let alive: HashMap<String, u32> = man.iter().map(|p| (p.id.clone(), 10)).collect();
        let (_, px, lines) = plan(d.path(), &f, &alive, false).unwrap();
        apply(d.path(), &f, &lines, &px, false).unwrap();
        let bound = load_sticky(d.path())["us1"].clone();
        let mut alive2 = alive.clone();
        alive2.remove(&bound);
        let (_, px, lines) = plan(d.path(), &f, &alive2, false).unwrap();
        assert!(matches!(
            lines
                .iter()
                .find(|l| l.row.account == "us1")
                .unwrap()
                .row
                .action,
            MatchAction::NeedsConfirm { .. }
        ));
        assert!(
            apply(d.path(), &f, &lines, &px, false).is_err(),
            "nothing to write without --rematch"
        );
        assert!(apply(d.path(), &f, &lines, &px, true).is_ok());
    }

    #[test]
    fn dns_cache_pins_until_ttl_logs_and_fails_closed_on_no_answer() {
        let d = tempfile::tempdir().unwrap();
        let c = DnsCache::new(d.path(), 60);
        let calls = std::cell::Cell::new(0);
        let look = |_: &str, _: u16| {
            calls.set(calls.get() + 1);
            Some("203.0.113.9".parse().unwrap())
        };
        let a = c.resolve("h.example", 1080, 1_000, &look);
        let b = c.resolve("h.example", 1080, 30_000, &look);
        assert_eq!(
            (a, b),
            (
                Some("203.0.113.9".parse().unwrap()),
                Some("203.0.113.9".parse().unwrap())
            )
        );
        assert_eq!(calls.get(), 1, "second call served from the pinned cache");
        let _ = c.resolve("h.example", 1080, 70_000, &look);
        assert_eq!(calls.get(), 2, "TTL over: looked up again");
        assert_eq!(c.resolve("none.example", 1, 1, &|_, _| None), None);
        // the failure is remembered briefly, so a polling GUI does not hammer DNS
        let n = std::cell::Cell::new(0);
        let fail = |_: &str, _: u16| {
            n.set(n.get() + 1);
            None
        };
        assert_eq!(c.resolve("bad.example", 1, 1_000, &fail), None);
        assert_eq!(c.resolve("bad.example", 1, 20_000, &fail), None);
        assert_eq!(n.get(), 1);
        assert_eq!(c.resolve("bad.example", 1, 70_000, &fail), None);
        assert_eq!(n.get(), 2, "retried after the minute");
    }

    #[test]
    fn preflight_reports_counts_geo_status_and_blocking_reasons() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("docs")).unwrap();
        std::fs::write(
            d.path().join("policy.toml"),
            include_str!("../../../policy.toml"),
        )
        .unwrap();
        std::fs::write(
            d.path().join("presets.toml"),
            include_str!("../../../presets.toml"),
        )
        .unwrap();
        std::fs::write(
            d.path().join("docs/accounts.yaml"),
            "accounts:\n  - {id: ok, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.1:1\"}\n  - {id: bad, region: Ca, locked_region: false, asn: 1, proxy_url: \"socks5://h.example:1\"}\n  - {id: acc_uk_demo, region: Uk, locked_region: true, asn: 1, proxy_url: \"socks5://u.example:1\", sample: true}\n",
        )
        .unwrap();
        let v = preflight_json(d.path(), None, &|_, _| None, false, false).unwrap();
        assert_eq!(v["canRun"], false);
        assert_eq!(
            v["accounts"],
            serde_json::json!({"active": 2, "excluded": 0, "sample": 1})
        );
        assert_eq!(v["blocking"][0]["account"], "bad");
        assert_eq!(v["geoip"]["status"], "missing");
        let p = preflight_json(d.path(), None, &|_, _| None, true, false).unwrap();
        assert_eq!(p["canRun"], true);
        assert_eq!(p["accounts"]["excluded"], 1);
        assert_eq!(
            p["excluded"][0]["hardBlocked"], false,
            "no IP: reported, cannot be blocked"
        );
    }
}
