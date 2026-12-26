//! `ipplane`: the operator app.
//!
//! ```text
//! ipplane validate [--root DIR]                     check config; exit 0 clean, 2 issues, 1 broken
//! ipplane plan     [--root DIR]                     dry-run report, touches nothing
//! ipplane run      [--root DIR] [--ttl-ms N] [--journal FILE] [--allow-issues]
//!                                                   (Windows, elevated) install the bypass and run
//! ipplane cleanup --force                           (Windows, elevated) remove leftover IppLane rules
//! ```
//! `run` reads operator commands from stdin (see `cli`), renews the dead-man lease while alive, and
//! rolls everything back on `quit`, on end of input, and — because the WFP session is dynamic — if
//! the process is killed or crashes.
#![forbid(unsafe_code)]

use std::path::PathBuf;

use ipplane_control_plane::cli::{load_fleet_config_from, system_resolver};
use ipplane_control_plane::fleet::{FleetConfig, FleetPlan};

const USAGE: &str = "usage: ipplane <validate|plan|run|cleanup|pool list|pool validate|pool add|pool sync|pool import|pool match|accounts sample|preflight> [--root DIR] [--ttl-ms N] [--journal FILE] [--allow-issues] [--force] [--headless] [--accounts-file FILE] [--resolve-dns] [--partial] [--lab] [pool add --id ID --country CC [--subdivision CC-XX] [--city C] [--asn N] [--cidr C].. [--proxy URL [--resolved-ip IP]].. | pool sync --preset FILE] [--yes] [pool import --file F [--region R] [--scheme S] [--allow-private] [--check] | pool match --dry-run|--apply [--rematch] [--check] | --rollback] [preflight [--json]] [accounts sample --count N --out FILE]";

#[derive(Debug, PartialEq, Eq)]
struct Opts {
    cmd: String,
    root: PathBuf,
    ttl_ms: u64,
    journal: Option<PathBuf>,
    allow_issues: bool,
    force: bool,
    headless: bool,
    accounts_file: Option<PathBuf>,
    resolve_dns: bool,
    partial: bool,
    lab: bool,
    sub: Option<String>,
    pool: PoolArgs,
    count: Option<usize>,
    out: Option<PathBuf>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct PoolArgs {
    id: Option<String>,
    country: Option<String>,
    subdivision: Option<String>,
    city: Option<String>,
    asn: Option<u32>,
    cidrs: Vec<String>,
    proxies: Vec<(String, Option<String>)>,
    preset: Option<PathBuf>,
    yes: bool,
    file: Option<PathBuf>,
    region: Option<String>,
    scheme: Option<String>,
    allow_private: bool,
    check: bool,
    dry_run: bool,
    apply: bool,
    rematch: bool,
    rollback: bool,
    json: bool,
}

/// Options that take a value, so `normalize_args` does not mistake the value for a command.
const VALUE_OPTS: [&str; 17] = [
    "--root",
    "--journal",
    "--ttl-ms",
    "--accounts-file",
    "--id",
    "--country",
    "--subdivision",
    "--city",
    "--asn",
    "--cidr",
    "--proxy",
    "--resolved-ip",
    "--preset",
    "--count",
    "--file",
    "--region",
    "--scheme",
];

/// Put the command words (`validate`, `pool list`, ...) first, so options may come before them
/// (`ipplane --root C:\\x validate` works like `ipplane validate --root C:\\x`).
fn normalize_args(args: &[String]) -> Vec<String> {
    let (mut words, mut opts) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with("--") {
            opts.push(a.clone());
            if (VALUE_OPTS.contains(&a.as_str()) || a == "--out") && i + 1 < args.len() {
                i += 1;
                opts.push(args[i].clone());
            }
        } else {
            words.push(a.clone());
        }
        i += 1;
    }
    words.extend(opts);
    words
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let args = normalize_args(args);
    let mut it = args.iter();
    let cmd = it.next().ok_or_else(|| USAGE.to_owned())?.clone();
    if ![
        "validate",
        "plan",
        "run",
        "cleanup",
        "pool",
        "accounts",
        "preflight",
    ]
    .contains(&cmd.as_str())
    {
        return Err(format!("lệnh `{cmd}` không hợp lệ; {USAGE}"));
    }
    let sub = if cmd == "accounts" {
        match it.next().map(String::as_str) {
            Some("sample") => Some("sample".to_owned()),
            _ => return Err(USAGE.to_owned()),
        }
    } else if cmd == "pool" {
        match it.next().map(String::as_str) {
            Some(s @ ("list" | "validate" | "add" | "sync" | "import" | "match")) => {
                Some(s.to_owned())
            }
            _ => return Err(USAGE.to_owned()),
        }
    } else {
        None
    };
    let mut o = Opts {
        cmd,
        root: PathBuf::from("."),
        ttl_ms: 30_000,
        journal: None,
        allow_issues: false,
        force: false,
        headless: false,
        accounts_file: None,
        resolve_dns: false,
        partial: false,
        lab: false,
        sub,
        pool: PoolArgs::default(),
        count: None,
        out: None,
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--root" => o.root = PathBuf::from(it.next().ok_or("--root needs a directory")?),
            "--journal" => {
                o.journal = Some(PathBuf::from(it.next().ok_or("--journal needs a file")?))
            }
            "--ttl-ms" => {
                o.ttl_ms = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|v| *v >= 3)
                    .ok_or("--ttl-ms needs a number of at least 3")?;
            }
            "--allow-issues" => o.allow_issues = true,
            "--partial" => o.partial = true,
            "--lab" => o.lab = true,
            "--force" => o.force = true,
            "--headless" => o.headless = true,
            "--accounts-file" => {
                o.accounts_file = Some(PathBuf::from(
                    it.next().ok_or("--accounts-file needs a file")?,
                ));
            }
            "--resolve-dns" => o.resolve_dns = true,
            "--yes" => o.pool.yes = true,
            "--file" => o.pool.file = Some(PathBuf::from(it.next().ok_or("--file needs a file")?)),
            "--region" => o.pool.region = Some(it.next().ok_or("--region needs a code")?.clone()),
            "--scheme" => o.pool.scheme = Some(it.next().ok_or("--scheme needs a scheme")?.clone()),
            "--allow-private" => o.pool.allow_private = true,
            "--check" => o.pool.check = true,
            "--dry-run" => o.pool.dry_run = true,
            "--apply" => o.pool.apply = true,
            "--rematch" => o.pool.rematch = true,
            "--rollback" => o.pool.rollback = true,
            "--json" => o.pool.json = true,
            "--count" => {
                o.count = Some(
                    it.next()
                        .and_then(|v| v.parse().ok())
                        .ok_or("--count needs a number")?,
                );
            }
            "--out" => o.out = Some(PathBuf::from(it.next().ok_or("--out needs a file")?)),
            "--id" => o.pool.id = Some(it.next().ok_or("--id needs a value")?.clone()),
            "--country" => {
                o.pool.country = Some(it.next().ok_or("--country needs a value")?.clone())
            }
            "--subdivision" => {
                o.pool.subdivision = Some(it.next().ok_or("--subdivision needs a value")?.clone())
            }
            "--city" => o.pool.city = Some(it.next().ok_or("--city needs a value")?.clone()),
            "--asn" => {
                o.pool.asn = Some(
                    it.next()
                        .and_then(|v| v.parse().ok())
                        .ok_or("--asn needs a number")?,
                );
            }
            "--cidr" => o
                .pool
                .cidrs
                .push(it.next().ok_or("--cidr needs a value")?.clone()),
            "--proxy" => o
                .pool
                .proxies
                .push((it.next().ok_or("--proxy needs a URL")?.clone(), None)),
            "--resolved-ip" => {
                let ip = it.next().ok_or("--resolved-ip needs an IP")?.clone();
                o.pool
                    .proxies
                    .last_mut()
                    .ok_or("--resolved-ip must follow a --proxy")?
                    .1 = Some(ip);
            }
            "--preset" => {
                o.pool.preset = Some(PathBuf::from(it.next().ok_or("--preset needs a file")?))
            }
            other => return Err(format!("unknown option `{other}`; {USAGE}")),
        }
    }
    Ok(o)
}

/// 2 = unprotected accounts, 3 = only country mismatches (a warning), 0 = clean.
fn exit_code(issues: usize, geo_mismatches: usize) -> i32 {
    if issues > 0 || geo_mismatches >= 1_000_000 {
        2
    } else if geo_mismatches > 0 {
        3
    } else {
        0
    }
}

/// Print GeoIP findings (offline database next to `policy.toml`) and return the mismatch count.
fn print_geo(root: &std::path::Path, plan: &FleetPlan, strict: bool) -> usize {
    use ipplane_control_plane::geo::{check_plan, render_findings, GeoDb, GeoVerdict};
    let db = GeoDb::load_from_root(root);
    let findings = check_plan(plan, &db);
    print!("{}", render_findings(db.status(), &findings));
    let mismatches = findings
        .iter()
        .filter(|f| matches!(f.verdict, GeoVerdict::Mismatch { .. }))
        .count();
    // strict_geo: a missing database counts as a blocking finding too
    if strict && db.status() != "loaded" {
        println!("BLOCK strict_geo: chưa có DB GeoIP ({})", db.status());
        return mismatches.max(1) + 1_000_000;
    }
    mismatches
}

/// Host names are never resolved behind the operator's back: DNS runs only with `--resolve-dns`
/// (and is then logged). Otherwise a host name needs an explicit `resolved_ip` in accounts.yaml.
fn resolver(o: &Opts) -> impl Fn(&str, u16) -> Option<std::net::IpAddr> {
    resolver_for(o.resolve_dns, &o.root)
}

/// With `--resolve-dns` host names go through the DNS cache (`cache/dns.json`, 10 minute TTL,
/// pinned until it ends, every lookup logged); without it nothing is ever resolved.
fn resolver_for(
    on: bool,
    root: &std::path::Path,
) -> impl Fn(&str, u16) -> Option<std::net::IpAddr> {
    let cache = ipplane_control_plane::pool_ops::DnsCache::new(root, 600);
    move |h, p| {
        if on {
            cache.resolve(
                h,
                p,
                ipplane_control_plane::pool_ops::now_ms(),
                &system_resolver,
            )
        } else {
            None
        }
    }
}

fn accounts_path(o: &Opts) -> PathBuf {
    o.accounts_file
        .clone()
        .unwrap_or_else(|| o.root.join("docs/accounts.yaml"))
}

/// `ipplane pool import|match`: build the manifest from raw lists, probe, and match proxies to
/// accounts that have no usable IP. Preview by default; `--apply` writes (backup, audit, sticky);
/// `--rollback` restores the latest `.bak`.
fn pool_match_cmd(o: &Opts) -> i32 {
    use ipplane_control_plane::pool_ops as ops;
    use ipplane_domain::proxy_pool::MatchAction;
    let a = &o.pool;
    if o.sub.as_deref() == Some("import") {
        let Some(f) = &a.file else {
            eprintln!(
                "ipplane: pool import needs --file FILE (và --region nếu file không có cột vùng)"
            );
            return 1;
        };
        let text = match std::fs::read_to_string(f) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("ipplane: {}: {e}", f.display());
                return 1;
            }
        };
        let scheme = a.scheme.as_deref().unwrap_or("http");
        let (rep, added) = match ops::import_into_manifest(
            &o.root,
            &text,
            a.region.as_deref(),
            scheme,
            a.allow_private,
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("ipplane: {e}");
                return 1;
            }
        };
        println!(
            "Nhập {}: thêm {added}, trùng {}, bị loại {}",
            f.display(),
            rep.duplicates,
            rep.rejected.len()
        );
        for r in &rep.rejected {
            println!("  loại dòng {}: {}", r.line, r.reason);
        }
        if a.check {
            return probe_manifest(&o.root);
        }
        return 0;
    }
    let file = accounts_path(o);
    println!("INFO accounts file: {}", file.display());
    if a.rollback {
        return match ops::rollback_bak(&file) {
            Ok(()) => {
                println!("Đã khôi phục {} từ .bak", file.display());
                0
            }
            Err(e) => {
                eprintln!("ipplane: {e}");
                1
            }
        };
    }
    if a.check || !o.root.join(ops::HEALTH).exists() {
        let code = probe_manifest(&o.root);
        if code != 0 {
            return code;
        }
    }
    let alive = ops::load_health(&o.root);
    let (_, proxies, lines) = match ops::plan(&o.root, &file, &alive, o.lab) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ipplane: {e}");
            return 1;
        }
    };
    for l in &lines {
        let (tag, extra) = match &l.row.action {
            MatchAction::Assign { .. } => ("+ GÁN     ", l.proxy.clone().unwrap_or_default()),
            MatchAction::KeepSticky => ("= GIỮ     ", "proxy đã ghim còn sống".to_owned()),
            MatchAction::Skip(why) => ("- BỎ QUA  ", why.clone()),
            MatchAction::NoProxy => (
                "! THIẾU   ",
                format!("không có proxy {} còn sống và chưa dùng", l.row.region),
            ),
            MatchAction::NeedsConfirm { .. } => (
                "? XÁC NHẬN",
                format!(
                    "proxy cũ đã chết, đề xuất {} (chạy --apply --rematch để đổi)",
                    l.proxy.clone().unwrap_or_default()
                ),
            ),
        };
        println!("{tag} {:<16} {:<3} {extra}", l.row.account, l.row.region);
    }
    if !a.apply {
        println!("DRY-RUN: chưa ghi gì. Thêm --apply để ghi (có backup .bak, audit, ghim sticky).");
        return 0;
    }
    match ops::apply(&o.root, &file, &lines, &proxies, a.rematch) {
        Ok(r) => {
            println!(
                "Đã ghi {} tài khoản: {}. Backup: {} (khôi phục: pool match --rollback)",
                r.changed.len(),
                r.changed.join(", "),
                r.backup.display()
            );
            0
        }
        Err(e) => {
            eprintln!("ipplane: {e}");
            1
        }
    }
}

fn probe_manifest(root: &std::path::Path) -> i32 {
    use ipplane_control_plane::pool_ops as ops;
    let entries = match ops::load_manifest(root) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ipplane: {e}");
            return 1;
        }
    };
    let res = ops::probe_all(&entries, 8, std::time::Duration::from_secs(3));
    let up = res.values().filter(|v| v.is_some()).count();
    println!(
        "Health: {up}/{} proxy còn sống (TCP connect)",
        entries.len()
    );
    match ops::save_health(root, &res) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ipplane: {e}");
            1
        }
    }
}

/// `ipplane preflight [--json]`: what turning ON would do. Exit 0 = clean, 3 = can run but
/// with excluded accounts or warnings, 2 = cannot run.
fn preflight_cmd(o: &Opts) -> i32 {
    let v = match ipplane_control_plane::pool_ops::preflight_json(
        &o.root,
        o.accounts_file.as_deref(),
        &resolver(o),
        o.partial,
        o.lab,
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ipplane: {e}");
            return 1;
        }
    };
    if o.pool.json {
        println!("{v}");
    } else {
        println!(
            "Preflight: {} · active {} · excluded {} · sample {}",
            if v["canRun"] == true {
                "CÓ THỂ BẬT"
            } else {
                "CHƯA THỂ BẬT"
            },
            v["accounts"]["active"],
            v["accounts"]["excluded"],
            v["accounts"]["sample"]
        );
        for b in v["blocking"].as_array().into_iter().flatten() {
            println!(
                "  CHẶN {}: {}",
                b["account"].as_str().unwrap_or("?"),
                b["reason"].as_str().unwrap_or("")
            );
        }
        for x in v["excluded"].as_array().into_iter().flatten() {
            println!(
                "  EXCLUDED {}: {} ({})",
                x["account"].as_str().unwrap_or("?"),
                x["reason"].as_str().unwrap_or(""),
                if x["hardBlocked"] == true {
                    "đã chặn cứng lane"
                } else {
                    "chưa có IP nên không chặn được"
                }
            );
        }
        println!(
            "  GeoIP: {} (mong đợi {}){}",
            v["geoip"]["status"].as_str().unwrap_or("?"),
            v["geoip"]["expected"].as_str().unwrap_or("?"),
            if v["geoip"]["blocks"] == true {
                " — strict_geo: CHẶN"
            } else {
                ""
            }
        );
    }
    if v["canRun"] != true {
        2
    } else if v["ok"] == true && v["geoip"]["status"] != "missing" {
        0
    } else {
        3
    }
}

/// `ipplane accounts sample --count N --out FILE`: write a rehearsal accounts file (never
/// overwrites an existing file).
fn accounts_sample(o: &Opts) -> i32 {
    let (Some(n), Some(out)) = (o.count, &o.out) else {
        eprintln!("ipplane: accounts sample needs --count N and --out FILE");
        return 1;
    };
    if out.exists() {
        eprintln!("ipplane: {} đã tồn tại; không ghi đè", out.display());
        return 2;
    }
    match ipplane_control_plane::accounts_edit::sample_accounts_yaml(n)
        .and_then(|y| std::fs::write(out, y).map_err(|e| e.to_string()))
    {
        Ok(()) => {
            println!(
                "Đã tạo {n} tài khoản mẫu: {}. Dùng: --accounts-file \"{}\" hoặc `?` ▸ File tài khoản.",
                out.display(),
                out.display()
            );
            0
        }
        Err(e) => {
            eprintln!("ipplane: {e}");
            1
        }
    }
}

/// `ipplane pool list|validate`: the geo hierarchy, then BLOCK / WARN lines.
/// Exit 2 = blocking problem (or any finding under `strict_geo`), 3 = warnings only, 0 = clean.
fn pool_cmd(o: &Opts) -> i32 {
    use ipplane_control_plane::pools;
    if matches!(o.sub.as_deref(), Some("add" | "sync")) {
        return pool_edit_cmd(o);
    }
    if matches!(o.sub.as_deref(), Some("import" | "match")) {
        return pool_match_cmd(o);
    }
    let (pools_v, issues, banner) = match pools::check(&o.root, o.accounts_file.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ipplane: {e}");
            return 1;
        }
    };
    let strict = ipplane_control_plane::policy_loader::load_policy(&o.root.join("policy.toml"))
        .map(|p| p.strict_geo)
        .unwrap_or(false);
    println!("INFO pools file: {} pool(s)", pools_v.len());
    print!("{}", pools::render_report(&pools_v, &issues, banner));
    pool_exit(&issues, strict, banner)
}

/// `ipplane pool add|sync`: preview, then write with `--yes` (backup + audit line).
fn pool_edit_cmd(o: &Opts) -> i32 {
    use ipplane_control_plane::pools_edit::{apply, plan_merge};
    use ipplane_domain::geo_pools::{parse_pools, GeoPool, PoolProxy, Severity};
    let file = o
        .accounts_file
        .clone()
        .unwrap_or_else(|| o.root.join("docs/accounts.yaml"));
    let text = match std::fs::read_to_string(&file) {
        Ok(t) => t.trim_start_matches('\u{feff}').to_owned(),
        Err(e) => {
            eprintln!("ipplane: {}: {e}", file.display());
            return 1;
        }
    };
    println!("INFO accounts file: {}", file.display());
    let add = o.sub.as_deref() == Some("add");
    let incoming: Vec<GeoPool> = if add {
        let a = &o.pool;
        let (Some(id), Some(country)) = (&a.id, &a.country) else {
            eprintln!("ipplane: pool add needs --id and --country");
            return 1;
        };
        vec![GeoPool {
            pool_id: id.clone(),
            country: country.clone(),
            subdivision: a.subdivision.clone(),
            city: a.city.clone(),
            asn: a.asn,
            cidrs: a.cidrs.clone(),
            proxies: a
                .proxies
                .iter()
                .map(|(p, r)| PoolProxy {
                    proxy: p.clone(),
                    resolved_ip: r.clone(),
                })
                .collect(),
        }]
    } else {
        let Some(f) = &o.pool.preset else {
            eprintln!("ipplane: pool sync needs --preset FILE");
            return 1;
        };
        match std::fs::read_to_string(f)
            .map_err(|e| e.to_string())
            .and_then(|t| parse_pools(&t))
        {
            Ok(v) => v,
            Err(e) => {
                eprintln!("ipplane: preset {}: {e}", f.display());
                return 1;
            }
        }
    };
    let plan = match plan_merge(&text, &incoming) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ipplane: {e}");
            return 1;
        }
    };
    for p in &plan.added {
        println!(
            "+ {} ({} {} {}; {} proxy)",
            p.pool_id,
            p.country,
            p.subdivision.as_deref().unwrap_or("-"),
            p.city.as_deref().unwrap_or("-"),
            p.proxies.len()
        );
    }
    for k in &plan.kept {
        println!("= {k} (đã có, giữ nguyên, không ghi đè)");
    }
    for i in &plan.issues {
        let tag = if i.severity == Severity::Block {
            "BLOCK"
        } else {
            "WARN "
        };
        println!("{tag} {}: {}", i.pool_id, i.message);
    }
    println!("Sau khi gộp: {} pool", plan.total_after);
    if add && !plan.kept.is_empty() {
        eprintln!("ipplane: pool_id đã tồn tại; dùng id khác");
        return 2;
    }
    if plan.blocked() {
        eprintln!("ipplane: có lỗi CHẶN; không ghi");
        return 2;
    }
    if !o.pool.yes {
        println!("DRY-RUN: chưa ghi gì. Thêm --yes để ghi (có backup + audit.log).");
        return 0;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0));
    let action = if add { "pool.add" } else { "pool.sync" };
    match apply(&o.root, &file, action, &plan, now) {
        Ok(b) => {
            println!("Đã ghi. Backup: {} · audit: docs/audit.log", b.display());
            0
        }
        Err(e) => {
            eprintln!("ipplane: {e}");
            1
        }
    }
}

/// The pool report appended to `validate` / `plan`; silent when no `geo_pools` are declared.
fn pool_section(o: &Opts, strict: bool) -> i32 {
    use ipplane_control_plane::pools;
    match pools::check(&o.root, o.accounts_file.as_deref()) {
        Ok((p, _, _)) if p.is_empty() => 0,
        Ok((p, issues, banner)) => {
            print!("{}", pools::render_report(&p, &issues, banner));
            pool_exit(&issues, strict, banner)
        }
        Err(e) => {
            eprintln!("ipplane: {e}");
            2
        }
    }
}

fn merge_codes(a: i32, b: i32) -> i32 {
    if a == 2 || b == 2 {
        2
    } else if a == 3 || b == 3 {
        3
    } else {
        a.max(b)
    }
}

fn pool_exit(issues: &[ipplane_domain::geo_pools::PoolIssue], strict: bool, banner: &str) -> i32 {
    use ipplane_domain::geo_pools::Severity;
    if issues.iter().any(|i| i.severity == Severity::Block)
        || (strict && (!issues.is_empty() || banner == "missing"))
    {
        2
    } else if issues.is_empty() {
        0
    } else {
        3
    }
}

fn load(o: &Opts) -> Result<(FleetConfig, FleetPlan), String> {
    let cfg = load_fleet_config_from(&o.root, o.accounts_file.as_deref(), &resolver(o))?;
    let mut plan = if o.lab {
        FleetPlan::build_lab(&cfg)
    } else {
        FleetPlan::build(&cfg)
    }
    .map_err(|e| e.to_string())?;
    if o.partial {
        announce_partial(&mut plan, o.cmd == "run");
    }
    Ok((cfg, plan))
}

/// Partial mode: accounts with a problem are left out of the run (EXCLUDED), each one listed.
fn announce_partial(plan: &mut FleetPlan, to_stderr: bool) {
    // `run` keeps stdout for the engine protocol (first line `ipplane: running`)
    let say = |m: String| {
        if to_stderr {
            eprintln!("{m}");
        } else {
            println!("{m}");
        }
    };
    let before: Vec<_> = plan.issues();
    let n = plan.exclude_unsafe();
    if n > 0 {
        say(format!(
            "PARTIAL: {n} tài khoản bị loại khỏi lượt chạy (EXCLUDED):"
        ));
        for (id, why) in before {
            say(format!("  EXCLUDED {}: {why}", id.0));
        }
    }
}

fn real_main(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ipplane: {e}");
            return 1;
        }
    };
    match o.cmd.as_str() {
        "cleanup" => cleanup(&o),
        "pool" => pool_cmd(&o),
        "preflight" => preflight_cmd(&o),
        "accounts" => accounts_sample(&o),
        "validate" | "plan" | "run" => {
            let (cfg, plan) = match load(&o) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ipplane: {e}");
                    return 1;
                }
            };
            let issues = plan.issues();
            match o.cmd.as_str() {
                "validate" => {
                    println!(
                        "{} account(s), {} issue(s)",
                        plan.entries.len(),
                        issues.len()
                    );
                    for (acc, msg) in &issues {
                        println!("UNPROTECTED {}: {msg}", acc.0);
                    }
                    let mismatches = print_geo(&o.root, &plan, cfg.policy.strict_geo);
                    merge_codes(
                        exit_code(issues.len(), mismatches),
                        pool_section(&o, cfg.policy.strict_geo),
                    )
                }
                "plan" => {
                    print!("{}", plan.render());
                    let mismatches = print_geo(&o.root, &plan, cfg.policy.strict_geo);
                    merge_codes(
                        exit_code(issues.len(), mismatches),
                        pool_section(&o, cfg.policy.strict_geo),
                    )
                }
                _ => {
                    if !issues.is_empty() && !o.allow_issues {
                        eprintln!(
                            "ipplane: refusing to run with {} issue(s); fix them (see `ipplane validate`), or pass --partial (run only the safe accounts, the rest are EXCLUDED) or --allow-issues (legacy: run anyway, unsafe accounts stay UNPROTECTED)",
                            issues.len()
                        );
                        return 2;
                    }
                    run(&o, plan)
                }
            }
        }
        _ => 1,
    }
}

/// Start the fleet on `backend` and drive it from stdin until `quit`/EOF (or forever with
/// `--headless`), renewing the dead-man lease through `heartbeat`, then roll everything back.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
fn run_fleet<B: ipplane_control_plane::fleet::FleetBackend>(
    o: &Opts,
    plan: FleetPlan,
    backend: B,
    clock: std::sync::Arc<ipplane_domain::clock::MonotonicClock>,
    mut heartbeat: impl FnMut(&ipplane_control_plane::fleet::Fleet<B>),
) -> i32 {
    use std::sync::mpsc;
    use std::time::Duration;

    use ipplane_control_plane::cli::run_loop;
    use ipplane_control_plane::fleet::Fleet;
    use ipplane_domain::journal::Journal;

    let journal = match &o.journal {
        Some(p) => match Journal::open(p) {
            Ok(j) => Some(j),
            Err(e) => {
                eprintln!("ipplane: journal {}: {e}", p.display());
                return 1;
            }
        },
        None => None,
    };
    let n = plan.entries.len();
    let mut fleet = match Fleet::start(plan, backend, clock, journal) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("ipplane: cannot start (run elevated?): {e}");
            return 1;
        }
    };
    // `reload-account <id>` re-reads the files under --root, so an edit saved by the GUI can be
    // applied to one running account without a restart.
    let (root, accounts_file, dns, partial, lab) = (
        o.root.clone(),
        o.accounts_file.clone(),
        o.resolve_dns,
        o.partial,
        o.lab,
    );
    fleet.set_reloader(Box::new(move || {
        let r = resolver_for(dns, &root);
        let cfg = load_fleet_config_from(&root, accounts_file.as_deref(), &r)?;
        let mut plan = if lab {
            FleetPlan::build_lab(&cfg)
        } else {
            FleetPlan::build(&cfg)
        }
        .map_err(|e| e.to_string())?;
        if partial {
            plan.exclude_unsafe();
        }
        Ok(plan)
    }));
    let apps = ipplane_control_plane::leak_guard::installed_apps(
        fleet.leak_policy(),
        &|name| std::env::var(name).ok(),
        &|path| std::path::Path::new(path).is_file(),
    );
    fleet.enable_leak_guard(&apps);
    eprintln!("INFO leak guard: {:?}", fleet.leak_guard());
    fleet.attach_gateway(&o.root);
    for (acc, port) in {
        let mut v: Vec<_> = fleet.local_ports().into_iter().collect();
        v.sort();
        v
    } {
        eprintln!("INFO local {acc} -> 127.0.0.1:{port}");
    }
    println!("ipplane: running {n} account(s); commands: status, log, signal, check, reload-account, quit");
    let (tx, rx) = mpsc::channel();
    let headless = o.headless;
    std::thread::spawn(move || {
        for line in std::io::stdin().lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
        // `--headless` (Task Scheduler, `< nul`): stdin EOF must not trigger the rollback, so keep
        // the sender alive and let the loop keep heartbeating until the process is stopped.
        if headless {
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
    });
    // at most a second, so that failing traffic is noticed without anybody typing a command
    let tick = Duration::from_millis((o.ttl_ms / 3).clamp(1, 1_000));
    let mut out = std::io::stdout();
    match run_loop(&mut fleet, &rx, tick, &mut |f| heartbeat(f), &mut out) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!(
                "ipplane: rollback failed: {e}; stop this process to let the OS remove the rules (or run `ipplane cleanup --force`)"
            );
            1
        }
    }
}

#[cfg(windows)]
fn run(o: &Opts, plan: FleetPlan) -> i32 {
    use std::sync::Arc;

    use ipplane_control_plane::fleet::WfpFleetBackend;
    use ipplane_domain::clock::MonotonicClock;

    let clock = Arc::new(MonotonicClock::new());
    let backend = match WfpFleetBackend::new(clock.clone(), o.ttl_ms) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ipplane: {e}");
            return 1;
        }
    };
    run_fleet(o, plan, backend, clock, |f| f.backend().heartbeat())
}

#[cfg(target_os = "macos")]
fn run(o: &Opts, plan: FleetPlan) -> i32 {
    use std::sync::Arc;

    use ipplane_control_plane::fleet::PfFleetBackend;
    use ipplane_domain::clock::MonotonicClock;

    let backend = match PfFleetBackend::system(o.ttl_ms) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ipplane: {e}");
            return 1;
        }
    };
    run_fleet(o, plan, backend, Arc::new(MonotonicClock::new()), |f| {
        f.backend().heartbeat()
    })
}

#[cfg(not(any(windows, target_os = "macos")))]
fn run(_: &Opts, _: FleetPlan) -> i32 {
    eprintln!("ipplane: `run` needs Windows (WFP) or macOS (pf)");
    1
}

#[cfg(windows)]
fn cleanup(o: &Opts) -> i32 {
    if !o.force {
        eprintln!("ipplane: cleanup also removes the rules of a running ipplane; stop it first, then pass --force");
        return 1;
    }
    match ipplane_platform::win::wfp::WfpEngine::open_static().and_then(|e| e.remove_all_ipplane())
    {
        Ok(n) => {
            println!("cleanup: removed {n} IppLane filter(s)");
            0
        }
        Err(e) => {
            eprintln!("ipplane: cleanup failed (run elevated?): {e}");
            1
        }
    }
}

#[cfg(target_os = "macos")]
fn cleanup(o: &Opts) -> i32 {
    use ipplane_platform::pf::{PfEngine, SysRunner, ANCHOR};
    if !o.force {
        eprintln!("ipplane: cleanup also removes the rules of a running ipplane; stop it first, then pass --force");
        return 1;
    }
    match PfEngine::new(SysRunner, ANCHOR).remove_all() {
        Ok(n) => {
            println!("cleanup: removed {n} IppLane pf rule(s)");
            0
        }
        Err(e) => {
            eprintln!("ipplane: cleanup failed (run with sudo?): {e}");
            1
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn cleanup(o: &Opts) -> i32 {
    if !o.force {
        eprintln!("ipplane: cleanup needs --force");
    } else {
        eprintln!("ipplane: cleanup needs Windows");
    }
    1
}

/// `ipplane pf-watchdog --ttl-ms N [--anchor A]` (internal, started by `ipplane run` on macOS):
/// every line on stdin is a heartbeat; on silence or EOF it flushes the pf anchor and exits, so a
/// crashed or frozen `ipplane run` cannot leave a BLOCK behind.
fn parse_watchdog_args(args: &[String]) -> Result<(u64, String), String> {
    let mut ttl = None;
    let mut anchor = ipplane_platform::pf::ANCHOR.to_owned();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--ttl-ms" => {
                ttl = it
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|v| *v > 0)
            }
            "--anchor" => anchor = it.next().ok_or("--anchor needs a value")?.clone(),
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    Ok((ttl.ok_or("--ttl-ms needs a positive number")?, anchor))
}

fn pf_watchdog(args: &[String]) -> i32 {
    use ipplane_platform::pf::{watch, Runner, SysRunner};
    let (ttl_ms, anchor) = match parse_watchdog_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ipplane pf-watchdog: {e}");
            return 1;
        }
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for _ in std::io::stdin().lines().map_while(Result::ok) {
            if tx.send(()).is_err() {
                break;
            }
        }
    });
    watch(&rx, std::time::Duration::from_millis(ttl_ms), || {
        let _ = SysRunner.pfctl(&["-a", &anchor, "-F", "all"], None);
    });
    0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("pf-watchdog") {
        std::process::exit(pf_watchdog(&args[1..]));
    }
    std::process::exit(real_main(&args));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn options_may_come_before_the_command_and_a_bad_command_is_named() {
        let o = parse_opts(&a(&[
            "--root",
            "C:\\ProgramData\\IppLane",
            "pool",
            "validate",
        ]))
        .unwrap();
        assert_eq!(
            (o.cmd.as_str(), o.sub.as_deref()),
            ("pool", Some("validate"))
        );
        assert_eq!(o.root, PathBuf::from("C:\\ProgramData\\IppLane"));
        let o = parse_opts(&a(&[
            "--root",
            "x",
            "validate",
            "--accounts-file",
            "f.yaml",
        ]))
        .unwrap();
        assert_eq!(o.cmd, "validate");
        assert_eq!(o.accounts_file, Some(PathBuf::from("f.yaml")));
        let o = parse_opts(&a(&[
            "--out", "o.yaml", "accounts", "sample", "--count", "3",
        ]))
        .unwrap();
        assert_eq!((o.count, o.out), (Some(3), Some(PathBuf::from("o.yaml"))));
        let e = parse_opts(&a(&["--root", "x", "frobnicate"])).unwrap_err();
        assert!(e.contains("`frobnicate`"), "{e}");
    }

    #[test]
    fn parses_options() {
        let o = parse_opts(&a(&[
            "run",
            "--root",
            "D:/cfg",
            "--ttl-ms",
            "9000",
            "--allow-issues",
            "--journal",
            "j.wal",
        ]))
        .unwrap();
        assert_eq!(o.cmd, "run");
        assert_eq!(o.root, PathBuf::from("D:/cfg"));
        assert_eq!((o.ttl_ms, o.allow_issues, o.force), (9000, true, false));
        assert_eq!(o.journal, Some(PathBuf::from("j.wal")));
    }

    #[test]
    fn exit_codes_distinguish_unprotected_from_country_mismatch() {
        assert_eq!(exit_code(0, 0), 0);
        assert_eq!(exit_code(1, 0), 2);
        assert_eq!(exit_code(1, 5), 2, "unprotected wins");
        assert_eq!(exit_code(0, 2), 3);
    }

    #[test]
    fn watchdog_args() {
        assert_eq!(
            parse_watchdog_args(&a(&["--ttl-ms", "3000", "--anchor", "x/y"])).unwrap(),
            (3000, "x/y".to_owned())
        );
        assert_eq!(
            parse_watchdog_args(&a(&["--ttl-ms", "5"])).unwrap().1,
            ipplane_platform::pf::ANCHOR
        );
        assert!(parse_watchdog_args(&a(&[])).is_err());
        assert!(parse_watchdog_args(&a(&["--ttl-ms", "0"])).is_err());
        assert!(parse_watchdog_args(&a(&["--bogus"])).is_err());
    }

    #[test]
    fn headless_flag_is_parsed_and_off_by_default() {
        assert!(parse_opts(&a(&["run", "--headless"])).unwrap().headless);
        assert!(!parse_opts(&a(&["run"])).unwrap().headless);
    }

    #[test]
    fn defaults_and_errors() {
        let o = parse_opts(&a(&["validate"])).unwrap();
        assert_eq!(
            (o.root.as_path(), o.ttl_ms),
            (std::path::Path::new("."), 30_000)
        );
        for bad in [
            &[][..],
            &["nope"],
            &["run", "--ttl-ms", "x"],
            &["run", "--ttl-ms", "1"],
            &["run", "--root"],
            &["run", "--wat"],
        ] {
            assert!(parse_opts(&a(bad)).is_err(), "{bad:?}");
        }
    }
}
