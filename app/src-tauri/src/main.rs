//! Tauri shell: exposes the Rust control plane to the UI.
//!
//! The fleet "engine" is a child `ipplane run` process (needs Administrator for WFP). The GUI
//! starts and stops it, reads `snapshot` from it, and sends `check` lines for quarantine retries.
//! Global BLOCK of all account traffic does not exist in the backend and is refused.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod mapping;
mod paths;
mod probe;
mod supervisor;
mod verify;
mod window_state;

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Mutex;

use tauri::{Emitter, LogicalSize, Manager, PhysicalPosition, WebviewWindow, WindowEvent};
use window_state::{ViewMode, WindowSettings};

use ipplane_control_plane::accounts_edit::{self, Applied, EditError, EditRequest};
use ipplane_control_plane::cli::load_fleet_config_from;
use ipplane_control_plane::fleet::{proxy_endpoint, FleetPlan, PlanState};
use ipplane_control_plane::geo::{
    mismatch_label, normalize, verdict, CachedLookup, CountryLookup, GeoDb, GeoVerdict,
};
use ipplane_control_plane::geo_probe::{probe_via_proxy, ProbeResult, DEFAULT_TARGET};
use ipplane_control_plane::local_proxy::{check_local_port, Check};
use ipplane_domain::accounts_loader::Region;
use serde_json::{json, Value};

use engine::{Engine, EngineEvent};
use mapping::{to_ui, AccountRow, Group, Inputs};
use supervisor::{Crash, Supervisor};
use verify::{Checks, Proof, Target};

struct AppState {
    /// Lock order: `starting`, `engine`, `sup`, `checks`.
    engine: Mutex<Option<Engine>>,
    /// Held while an engine process is being started, so there is never a second one.
    starting: Mutex<()>,
    /// Whether the fleet should be on, and the bounded restarts after a crash.
    sup: Mutex<Supervisor>,
    /// Which accounts were proven to reach the Internet through their proxy.
    checks: Mutex<Checks>,
    /// Remembered window position, mode, pin and tray preference.
    win: Mutex<WindowSettings>,
    /// Offline GeoIP database with a per-IP cache (reloaded when the file appears).
    geo: Mutex<CachedLookup<GeoDb>>,
    /// Results of "Kiểm tra IP thật", keyed by account id and proxy endpoint.
    probes: Mutex<std::collections::HashMap<(String, String), ProbeResult>>,
    /// The last saved edit, for one-touch undo.
    last_edit: Mutex<Option<Applied>>,
    /// Last proxy latency probe: when, and the median in ms.
    ping: Mutex<Option<(std::time::Instant, Option<u32>)>>,
    /// Handed to every engine; the watchdog thread listens and wakes at once.
    events: Sender<EngineEvent>,
}

/// Probe proxy endpoints at most every 30 s (each probe is one TCP connect per proxy).
fn ping_ms(st: &AppState, rows: &[AccountRow]) -> Option<u32> {
    let mut g = st.ping.lock().ok()?;
    if let Some((t, v)) = *g {
        if t.elapsed() < std::time::Duration::from_secs(30) {
            return v;
        }
    }
    let targets: Vec<std::net::SocketAddr> = rows
        .iter()
        .filter_map(|r| {
            let ip: std::net::IpAddr = r.ip.as_ref()?.parse().ok()?;
            let port: u16 = r.endpoint.rsplit_once(':')?.1.parse().ok()?;
            Some(std::net::SocketAddr::new(ip, port))
        })
        .collect();
    let v = probe::median_connect_ms(&targets, std::time::Duration::from_millis(800));
    *g = Some((std::time::Instant::now(), v));
    v
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Folders that may hold the installed `defaults/` directory.
fn resource_dirs() -> Vec<PathBuf> {
    let exe = exe_dir();
    vec![exe.join("../Resources"), exe]
}

/// The config folder: `IPPLANE_ROOT`, else the exe folder (portable zip), else the per-machine
/// data folder seeded once from the installer's `defaults/` (never overwritten on upgrade).
fn root() -> PathBuf {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let c = paths::resolve_root(
            std::env::var_os("IPPLANE_ROOT").map(PathBuf::from),
            &exe_dir(),
            &resource_dirs(),
            paths::default_data_dir(),
        );
        if let Some(defaults) = &c.seed_from {
            let _ = paths::seed_missing(defaults, &c.root);
        }
        c.root
    })
    .clone()
}

/// `ipplane.exe` on Windows, `ipplane` elsewhere.
fn tool(name: &str) -> PathBuf {
    let name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let dir = std::env::var_os("IPPLANE_BIN").map_or_else(exe_dir, PathBuf::from);
    let direct = dir.join(&name);
    let found = if direct.exists() {
        direct
    } else {
        let bundled = dir.join("../Resources").join(&name); // macOS .app layout
        if bundled.exists() {
            bundled
        } else {
            direct
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(&found) {
            let mut p = m.permissions();
            if p.mode() & 0o111 == 0 {
                p.set_mode(p.mode() | 0o755);
                let _ = std::fs::set_permissions(&found, p);
            }
        }
    }
    found
}

/// The accounts file the operator picked (None = `docs/accounts.yaml` under the root).
static ACCOUNTS_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

fn accounts_file() -> Option<PathBuf> {
    if let Some(f) = ACCOUNTS_FILE.lock().ok().and_then(|g| g.clone()) {
        return Some(f);
    }
    // lab mode has its own file so the samples never mix with production data
    let sample = root().join("docs/accounts.sample.yaml");
    (lab() && sample.exists()).then_some(sample)
}

/// Operator opt-in (saved in window-state.json): run only the safe accounts.
static PARTIAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Resolve proxy host names through the logged DNS cache (default on in v0.1.3).
static AUTO_DNS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Lab mode (Nâng cao): `sample` accounts run with public proxies, clearly labelled.
static LAB: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn lab() -> bool {
    LAB.load(std::sync::atomic::Ordering::Relaxed)
}

/// v0.1.4: partial is the only mode of the app (accounts without a lane are EXCLUDED, the rest
/// run); the saved opt-in is kept only for older settings files.
fn partial() -> bool {
    let _ = PARTIAL.load(std::sync::atomic::Ordering::Relaxed);
    true
}

fn auto_dns() -> bool {
    AUTO_DNS.load(std::sync::atomic::Ordering::Relaxed)
}

fn plan() -> Result<FleetPlan, String> {
    let cfg = load_fleet_config_from(&root(), accounts_file().as_deref(), &resolve_system)?;
    let mut p = if lab() {
        FleetPlan::build_lab(&cfg)
    } else {
        FleetPlan::build(&cfg)
    }
    .map_err(|e| e.to_string())?;
    // zero-config: partial is always on in the app; broken accounts are EXCLUDED, never a stop
    if partial() {
        p.exclude_unsafe();
    }
    Ok(p)
}

fn plan_groups(p: &FleetPlan) -> Vec<Group> {
    let mut map = std::collections::BTreeMap::<String, Group>::new();
    for e in p.entries.iter().filter(|e| e.state != PlanState::Sample) {
        let name = e
            .account
            .group
            .clone()
            .unwrap_or_else(|| "ungrouped".into());
        let g = map.entry(name.clone()).or_insert(Group {
            name,
            accounts: 0,
            active: 0,
            verified: 0, // nothing passes through a proxy while the fleet is off
        });
        g.accounts += 1;
        if e.state == PlanState::Active && e.issues.is_empty() {
            g.active += 1;
        }
    }
    map.into_values().collect()
}

fn plan_rows(p: &FleetPlan) -> Vec<AccountRow> {
    p.entries
        .iter()
        .map(|e| AccountRow {
            id: e.id.0.clone(),
            group: e
                .account
                .group
                .clone()
                .unwrap_or_else(|| "ungrouped".into()),
            region: e.account.region.code().to_owned(),
            endpoint: proxy_endpoint(&e.account.proxy_url),
            ip: e.lane.as_ref().map(|l| l.ip.to_string()),
            state: "Stopped".into(),
            blocked: false,
            locked: e.locked,
            detected: None,
            verdict: "unknown".into(),
            source: "db".into(),
            asn: None,
            plan_state: plan_state_name(&e.state).into(),
            exclude_reason: match &e.state {
                PlanState::Excluded(r) => Some(r.clone()),
                _ => None,
            },
            proof: "unknown".into(),
        })
        .collect()
}

fn plan_state_name(s: &PlanState) -> &'static str {
    match s {
        PlanState::Active => "active",
        PlanState::Excluded(_) => "excluded",
        PlanState::Sample => "sample",
    }
}

/// The engine's own snapshot and the epoch it belongs to; `None` when no engine answers.
fn engine_snapshot(st: &AppState) -> Result<Option<(u64, Value)>, String> {
    let mut g = st.engine.lock().map_err(|e| e.to_string())?;
    let Some(v) = g
        .as_mut()
        .and_then(|e| e.call("snapshot").ok())
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
    else {
        return Ok(None);
    };
    let mut sup = st.sup.lock().map_err(|e| e.to_string())?;
    sup.set_dead(dead_ids(&v));
    Ok(Some((sup.epoch(), v)))
}

/// Ids of the failed-over or quarantined accounts in an engine snapshot.
fn dead_ids(v: &Value) -> Vec<String> {
    v["dead"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|d| d["id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Mark every account in service with its proxy check and count the proven ones per group.
fn apply_proofs(
    st: &AppState,
    epoch: u64,
    rows: &mut [AccountRow],
    groups: &mut [Group],
) -> Result<(), String> {
    let checks = st.checks.lock().map_err(|e| e.to_string())?;
    let now = std::time::Instant::now();
    for r in rows
        .iter_mut()
        .filter(|r| r.state == "Active" && !r.blocked)
    {
        let proof = checks.proof(epoch, &r.id, &r.endpoint, now);
        r.proof = match proof {
            Proof::Passed => "passed",
            Proof::Failed => "failed",
            Proof::Unknown => "unknown",
        }
        .into();
        if proof == Proof::Passed {
            if let Some(g) = groups.iter_mut().find(|g| g.name == r.group) {
                g.verified = (g.verified + 1).min(g.active);
            }
        }
    }
    Ok(())
}

fn snapshot_json(st: &AppState) -> Result<Value, String> {
    let p = plan()?;
    let rules_total =
        u32::try_from(p.entries.iter().filter(|e| e.lane.is_some()).count()).unwrap_or(0);
    // An engine that does not answer is not an error of the snapshot: the fleet is shown as down
    // (never with the last known green) and the supervisor replaces the process.
    let live = engine_snapshot(st)?;
    if let Some((epoch, v)) = live {
        let mut groups: Vec<Group> = v["groups"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|g| Group {
                        name: g["group"].as_str().unwrap_or("?").to_owned(),
                        accounts: g["accounts"].as_u64().unwrap_or(0) as u32,
                        active: g["active"].as_u64().unwrap_or(0) as u32,
                        verified: 0,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut rows: Vec<AccountRow> = v["accounts"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|x| AccountRow {
                        id: x["id"].as_str().unwrap_or("?").to_owned(),
                        group: x["group"].as_str().unwrap_or("ungrouped").to_owned(),
                        region: x["region"].as_str().unwrap_or("?").to_owned(),
                        endpoint: x["endpoint"].as_str().unwrap_or("?").to_owned(),
                        ip: x["ip"].as_str().map(str::to_owned),
                        state: x["state"].as_str().unwrap_or("?").to_owned(),
                        blocked: x["blocked"].as_bool().unwrap_or(false),
                        locked: x["locked"].as_bool().unwrap_or(false),
                        detected: None,
                        verdict: "unknown".into(),
                        source: "db".into(),
                        asn: None,
                        plan_state: x["planState"].as_str().unwrap_or("active").to_owned(),
                        exclude_reason: x["excludeReason"].as_str().map(str::to_owned),
                        proof: "unknown".into(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        apply_proofs(st, epoch, &mut rows, &mut groups)?;
        let geo_db = enrich_geo(st, &mut rows);
        let ping = ping_ms(st, &rows);
        let mut ui = to_ui(&Inputs {
            geo_db,
            accounts: &rows,
            ping_ms: ping,
            running: true,
            restarting: false,
            fault: None,
            armed: v["armed"].as_bool().unwrap_or(false),
            paused: v["paused"].as_bool().unwrap_or(false),
            groups: &groups,
            rules_total,
        });
        ui["leakGuard"] = v["leakGuard"].clone();
        ui["partial"] = json!({
            "excluded": v["excluded"].as_u64().unwrap_or(0),
            "sample": v["samples"].as_u64().unwrap_or(0),
            "optIn": partial(),
        });
        return Ok(ui);
    }
    let mut rows = plan_rows(&p);
    let geo_db = enrich_geo(st, &mut rows);
    let ping = ping_ms(st, &rows);
    let (restarting, fault) = {
        let sup = st.sup.lock().map_err(|e| e.to_string())?;
        (sup.desired(), sup.fault().map(str::to_owned))
    };
    let mut ui = to_ui(&Inputs {
        geo_db,
        accounts: &rows,
        ping_ms: ping,
        running: false,
        restarting,
        fault: fault.as_deref(),
        armed: false,
        paused: false,
        groups: &plan_groups(&p),
        rules_total,
    });
    let count = |s: &str| rows.iter().filter(|r| r.plan_state == s).count();
    ui["partial"] =
        json!({ "excluded": count("excluded"), "sample": count("sample"), "optIn": partial() });
    Ok(ui)
}

#[tauri::command]
fn get_snapshot(st: tauri::State<AppState>) -> Result<Value, String> {
    snapshot_json(&st)
}

/// Lines that open every preview: which file was counted and how many accounts the result has;
/// for "Đồng bộ preset" also a warning (with the fix) when the file holds fewer than 100.
/// A preset only applies to accounts that exist: it never invents the missing ones.
fn source_notes(kind: &str, count: usize, source: &std::path::Path) -> Vec<String> {
    let mut v = vec![format!(
        "Nguồn: {} — {count} tài khoản (kết quả sau áp preset)",
        source.display()
    )];
    if kind == "syncPreset" && count < 100 {
        v.push(format!(
            "CẢNH BÁO: file nguồn chỉ có {count} tài khoản, ít hơn 100 mà preset nhắm tới; preset chỉ áp cho tài khoản đang có, không tự tạo thêm. Cách sửa: (1) trỏ file đủ 100 tài khoản (có resolved_ip) tại Hướng dẫn ▸ File tài khoản, hoặc (2) thêm tài khoản vào file này; để diễn tập: `ipplane accounts sample --count 100 --out <file>`."
        ));
    }
    v
}

#[tauri::command]
fn dry_run(st: tauri::State<AppState>, action: Value) -> Result<Value, String> {
    let p = plan()?;
    let kind = action["kind"].as_str().unwrap_or("");
    // INFO: which file this preview counts, and how many accounts the result holds
    let source = accounts_file().unwrap_or_else(|| root().join("docs/accounts.yaml"));
    let count = p.entries.len();
    let mut lines: Vec<Value> = p
        .render()
        .lines()
        .map(|l| json!({ "op": "keep", "rule": l }))
        .collect();
    let mut issues: Vec<String> = p
        .issues()
        .into_iter()
        .map(|(a, m)| format!("{}: {m}", a.0))
        .collect();
    if kind == "toggleFleet" && action["on"].as_bool() == Some(true) && p.active().is_empty() {
        issues.push(
            "Không có tài khoản nào đạt để chạy (tất cả là mẫu, bị loại hoặc thiếu IP).".into(),
        );
    }
    match kind {
        "setBlock" if action["on"].as_bool() == Some(true) => {
            issues.push("Chặn toàn bộ lưu lượng tài khoản chưa có trong backend (chỉ khóa theo làn).".into());
        }
        "wfpCleanup" => lines.insert(0, json!({ "op": "remove", "rule": "ipplane-diag --wfp-cleanup --force (dừng ipplane run trước)" })),
        "retryQuarantine" => lines.insert(0, json!({ "op": "add", "rule": "check <tài khoản cách ly> clean (1 nhịp probation)" })),
        _ => {}
    }
    // Country mismatches are warnings (they do not block applying), listed like `ipplane validate`.
    let warnings: Vec<String> = {
        let geo = geo_for_edit(&st)?;
        let status = geo.inner().status();
        let findings = ipplane_control_plane::geo::check_plan(&p, &*geo);
        ipplane_control_plane::geo::render_findings(status, &findings)
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let mut warnings = warnings;
    for (n, w) in source_notes(kind, count, &source).into_iter().enumerate() {
        warnings.insert(n, w);
    }
    // EXCLUDED / SAMPLE are never silent: the yellow banner lists them in every preview
    for e in &p.entries {
        match &e.state {
            PlanState::Excluded(r) => warnings.push(format!(
                "EXCLUDED {}: {r} ({})",
                e.id.0,
                if e.lane.is_some() {
                    "đã chặn cứng lane"
                } else {
                    "chưa có IP nên không chặn được lưu lượng"
                }
            )),
            PlanState::Sample => {
                warnings.push(format!("SAMPLE {}: mẫu, bỏ qua và không tính", e.id.0))
            }
            PlanState::Active => {}
        }
    }
    Ok(json!({
        "ok": issues.is_empty(),
        "lines": lines,
        "issues": issues,
        "warnings": warnings,
        "rails": ["BLOCK weight < mọi PERMIT", "Control permit giữ nguyên", "F4: UK island không bị lật"],
    }))
}

/// Start an engine process. Accounts in `dead` are taken out of service again before anyone
/// uses it, so a restart never reopens the lane of a quarantined account.
fn launch(dead: &[String], events: Sender<EngineEvent>) -> Result<Engine, String> {
    let mut extra: Vec<&str> = Vec::new();
    if partial() {
        extra.push("--partial");
    }
    if auto_dns() {
        extra.push("--resolve-dns");
    }
    if lab() {
        extra.push("--lab");
    }
    let mut e = Engine::spawn(
        &tool("ipplane"),
        &root(),
        accounts_file().as_deref(),
        &extra,
        events,
    )?;
    for id in dead {
        e.call(&format!("signal {id} netfail"))?; // ids removed from the config get an error reply
    }
    Ok(e)
}

fn start(st: &AppState) -> Result<(), String> {
    let _one = st.starting.lock().map_err(|e| e.to_string())?;
    {
        let mut g = st.engine.lock().map_err(|e| e.to_string())?;
        if g.as_mut().is_some_and(Engine::is_alive) {
            return Ok(());
        }
        *g = None;
    }
    let (epoch, dead) = {
        let sup = st.sup.lock().map_err(|e| e.to_string())?;
        (sup.epoch(), sup.dead().to_vec())
    };
    let e = launch(&dead, st.events.clone())?;
    let mut g = st.engine.lock().map_err(|e| e.to_string())?;
    let mut sup = st.sup.lock().map_err(|e| e.to_string())?;
    if sup.epoch() != epoch {
        drop(sup);
        drop(g);
        let _ = e.stop();
        return Err("đã tắt trong lúc đang bật".into());
    }
    sup.started();
    *g = Some(e);
    Ok(())
}

fn stop(st: &AppState) -> Result<(), String> {
    let e = {
        let mut g = st.engine.lock().map_err(|e| e.to_string())?;
        st.sup.lock().map_err(|e| e.to_string())?.stopped();
        g.take()
    };
    e.map_or(Ok(()), Engine::stop)
}

/// The fleet is on, or meant to be on and about to be restarted.
fn is_on(st: &AppState) -> bool {
    st.engine.lock().is_ok_and(|g| g.is_some()) || st.sup.lock().is_ok_and(|s| s.desired())
}

#[tauri::command]
fn apply(st: tauri::State<AppState>, action: Value) -> Result<(), String> {
    match action["kind"].as_str().unwrap_or("") {
        "toggleFleet" => {
            if action["on"].as_bool() == Some(true) {
                start(&st)
            } else {
                stop(&st)
            }
        }
        "syncPreset" => {
            plan()?; // refuse when the plan has fatal errors
                     // Dead accounts must stay dead across the restart, or their lanes would reopen.
            let dead = match engine_snapshot(&st)? {
                Some((_, v)) => dead_ids(&v),
                None => st.sup.lock().map_err(|e| e.to_string())?.dead().to_vec(),
            };
            stop(&st)?;
            start(&st)?;
            if !dead.is_empty() {
                let mut g = st.engine.lock().map_err(|e| e.to_string())?;
                if let Some(e) = g.as_mut() {
                    for id in dead {
                        let _ = e.call(&format!("signal {id} netfail")); // unknown ids (removed from config) are ignored
                    }
                }
            }
            Ok(())
        }
        "retryQuarantine" => {
            let net = action["network"].as_str().unwrap_or("");
            let mut g = st.engine.lock().map_err(|e| e.to_string())?;
            let e = g
                .as_mut()
                .ok_or("Đội tài khoản chưa chạy (bật công tắc trước).")?;
            let v: Value = serde_json::from_str(&e.call("snapshot")?).map_err(|e| e.to_string())?;
            for d in v["dead"].as_array().cloned().unwrap_or_default() {
                if d["group"].as_str() == Some(net) {
                    if let Some(id) = d["id"].as_str() {
                        e.call(&format!("check {id} clean"))?;
                    }
                }
            }
            Ok(())
        }
        "wfpCleanup" => {
            stop(&st)?;
            let status = std::process::Command::new(tool("ipplane-diag"))
                .args([
                    if cfg!(target_os = "macos") {
                        "--pf-cleanup"
                    } else {
                        "--wfp-cleanup"
                    },
                    "--force",
                ])
                .status()
                .map_err(|e| e.to_string())?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("ipplane-diag thoát với mã {status}"))
            }
        }
        "setBlock" if action["on"].as_bool() == Some(false) => Ok(()),
        _ => Err("Thao tác này chưa được backend hỗ trợ.".into()),
    }
}

#[tauri::command]
fn rollback(st: tauri::State<AppState>, action: Value) -> Result<(), String> {
    match action["kind"].as_str().unwrap_or("") {
        "toggleFleet" => {
            if action["on"].as_bool() == Some(true) {
                stop(&st)
            } else {
                start(&st)
            }
        }
        _ => Ok(()), // sync/retry/cleanup have no state to undo beyond what the engine rolls back itself
    }
}

#[tauri::command]
fn diagnostics() -> Result<String, String> {
    let p = plan()?;
    Ok(format!(
        "validate: {} tài khoản, {} vấn đề",
        p.entries.len(),
        p.issues().len()
    ))
}

/// Fill each row with the detected country: a probe result if there is one, else the offline
/// database. Returns the database status. A missing database is a normal state.
fn enrich_geo(st: &AppState, rows: &mut [AccountRow]) -> &'static str {
    let Ok(mut geo) = st.geo.lock() else {
        return "missing";
    };
    if geo.inner().status() != "loaded"
        && (root().join(ipplane_control_plane::geo::DB_FILE).exists()
            || root()
                .join(ipplane_control_plane::geo::BUNDLED_DB_FILE)
                .exists())
    {
        *geo = CachedLookup::new(GeoDb::load_from_root(&root()));
    }
    let probes = st.probes.lock().ok();
    for r in rows.iter_mut() {
        let probed = probes
            .as_ref()
            .and_then(|p| p.get(&(r.id.clone(), r.endpoint.clone())));
        let (detected, source, asn) = match probed {
            Some(p) => (Some(p.country.clone()), "probe", p.asn.clone()),
            None => (
                r.ip.as_ref()
                    .and_then(|ip| ip.parse().ok())
                    .and_then(|ip| geo.country(ip))
                    .map(|c| normalize(&c)),
                "db",
                None,
            ),
        };
        r.verdict = match verdict(&r.region, detected.as_deref()) {
            GeoVerdict::Match => "match",
            GeoVerdict::Mismatch { .. } => "mismatch",
            GeoVerdict::Unknown => "unknown",
        }
        .to_owned();
        r.detected = detected;
        r.source = source.to_owned();
        r.asn = asn;
    }
    geo.inner().status()
}

/// Host names are resolved only when the operator left "Tự tra DNS" on (default): through the
/// logged, TTL-pinned cache in `cache/dns.json`. With it off, only an explicit `resolved_ip`
/// in accounts.yaml counts.
fn resolve_system(host: &str, port: u16) -> Option<std::net::IpAddr> {
    if !auto_dns() {
        return None;
    }
    ipplane_control_plane::pool_ops::DnsCache::new(&root(), 600).resolve(
        host,
        port,
        ipplane_control_plane::pool_ops::now_ms(),
        &ipplane_control_plane::pool_ops::system_lookup,
    )
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn verdict_json(v: &GeoVerdict) -> Value {
    match v {
        GeoVerdict::Match => json!({ "kind": "match" }),
        GeoVerdict::Mismatch { declared, detected } => json!({
            "kind": "mismatch", "declared": declared, "detected": detected,
            "label": mismatch_label(declared, detected),
        }),
        GeoVerdict::Unknown => json!({ "kind": "unknown" }),
    }
}

/// Build an [`EditRequest`] from the UI payload; a pool name supplies the URL and region.
fn edit_request(req: &Value) -> Result<EditRequest, String> {
    let id = req["id"].as_str().ok_or("thiếu id")?.to_owned();
    let mut proxy_url = req["proxyUrl"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut region = req["region"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|c| Region::from_code(c).ok_or_else(|| format!("mã nước không hỗ trợ: {c}")))
        .transpose()?;
    if let Some(name) = req["poolName"].as_str().filter(|s| !s.is_empty()) {
        let pool = accounts_edit::load_pool(&root()).map_err(|e| e.to_string())?;
        let e = pool
            .iter()
            .find(|e| e.name == name)
            .ok_or_else(|| format!("không có `{name}` trong proxy-pool.yaml"))?;
        proxy_url = Some(e.proxy_url.clone());
        if region.is_none() {
            region = e.region;
        }
    }
    Ok(EditRequest {
        id,
        proxy_url,
        region,
        resolved_ip: req["resolvedIp"].as_str().map(str::to_owned),
        confirm_locked: req["confirmLocked"].as_bool().unwrap_or(false),
    })
}

fn geo_for_edit(st: &AppState) -> Result<std::sync::MutexGuard<'_, CachedLookup<GeoDb>>, String> {
    let mut g = st.geo.lock().map_err(|e| e.to_string())?;
    if g.inner().status() != "loaded" {
        *g = CachedLookup::new(GeoDb::load_from_root(&root()));
    }
    Ok(g)
}

#[tauri::command]
fn get_pool() -> Result<Value, String> {
    let pool = accounts_edit::load_pool(&root()).map_err(|e| e.to_string())?;
    Ok(Value::Array(
        pool.iter()
            .map(|e| {
                json!({
                    "name": e.name,
                    "display": ipplane_domain::killswitch::redact_proxy_url(&e.proxy_url),
                    "region": e.region.map(|r| r.code()),
                })
            })
            .collect(),
    ))
}

#[tauri::command]
fn edit_preview(st: tauri::State<AppState>, req: Value) -> Result<Value, String> {
    let r = edit_request(&req)?;
    let geo = geo_for_edit(&st)?;
    match accounts_edit::preview_edit(&root(), &r, &*geo, &resolve_system) {
        Ok(p) => Ok(json!({
            "ok": p.blocking.is_empty(),
            "diff": p.diff.iter().map(|(op, line)| json!({ "op": if *op == '-' { "remove" } else { "add" }, "rule": line })).collect::<Vec<_>>(),
            "blocking": p.blocking, "warnings": p.warnings, "newLane": p.new_lane,
            "detected": p.detected, "verdict": verdict_json(&p.verdict), "locked": p.locked,
        })),
        Err(EditError::LockedNeedsConfirm) => Ok(json!({
            "ok": false, "needsConfirm": true, "error": EditError::LockedNeedsConfirm.to_string(),
        })),
        Err(e) => Ok(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[tauri::command]
fn edit_apply(st: tauri::State<AppState>, req: Value) -> Result<Value, String> {
    let r = edit_request(&req)?;
    let applied = {
        let geo = geo_for_edit(&st)?;
        accounts_edit::apply_to_disk(&root(), &r, &*geo, &resolve_system, now_ms())
            .map_err(|e| e.to_string())?
    };
    let mut reloaded = false;
    if let Some(e) = st.engine.lock().map_err(|e| e.to_string())?.as_mut() {
        match e.call(&format!("reload-account {}", r.id)) {
            Ok(reply) if !reply.starts_with("error") => reloaded = true,
            Ok(reply) => {
                accounts_edit::undo(&root(), &applied).map_err(|e| e.to_string())?;
                return Err(format!("engine từ chối, đã hoàn tác file: {reply}"));
            }
            Err(err) => {
                accounts_edit::undo(&root(), &applied).map_err(|e| e.to_string())?;
                return Err(format!(
                    "không áp dụng được vào engine, đã hoàn tác file: {err}"
                ));
            }
        }
    }
    *st.last_edit.lock().map_err(|e| e.to_string())? = Some(applied);
    if let Ok(mut p) = st.probes.lock() {
        p.retain(|(id, _), _| *id != r.id); // the old probe no longer describes this proxy
    }
    Ok(json!({ "id": r.id, "reloaded": reloaded, "canUndo": true }))
}

#[tauri::command]
fn edit_undo(st: tauri::State<AppState>) -> Result<Value, String> {
    let applied = st
        .last_edit
        .lock()
        .map_err(|e| e.to_string())?
        .take()
        .ok_or("không có thay đổi nào để hoàn tác")?;
    accounts_edit::undo(&root(), &applied).map_err(|e| e.to_string())?;
    let mut reloaded = false;
    if let Some(e) = st.engine.lock().map_err(|e| e.to_string())?.as_mut() {
        reloaded = e
            .call(&format!("reload-account {}", applied.id))
            .is_ok_and(|r| !r.starts_with("error"));
    }
    Ok(json!({ "id": applied.id, "reloaded": reloaded }))
}

/// "Kiểm tra IP thật": ask the endpoint through the account's own proxy; never directly.
#[tauri::command]
fn probe_account(st: tauri::State<AppState>, id: String) -> Result<Value, String> {
    let p = plan()?;
    let e = p
        .entries
        .iter()
        .find(|e| e.id.0 == id)
        .ok_or("không có tài khoản này")?;
    let endpoint = proxy_endpoint(&e.account.proxy_url);
    let declared = e.account.region.code().to_owned();
    let res = probe_via_proxy(
        &e.account.proxy_url,
        &DEFAULT_TARGET,
        std::time::Duration::from_secs(8),
    )
    .map_err(|e| e.to_string())?;
    let v = verdict(&declared, Some(&res.country));
    st.probes
        .lock()
        .map_err(|e| e.to_string())?
        .insert((id, endpoint), res.clone());
    Ok(json!({
        "country": res.country, "exitIp": res.exit_ip, "asn": res.asn,
        "declared": declared, "verdict": verdict_json(&v),
    }))
}

fn settings_file(app: &tauri::AppHandle) -> PathBuf {
    app.path()
        .app_config_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("window-state.json")
}

fn persist(app: &tauri::AppHandle, st: &AppState) {
    if let Ok(s) = st.win.lock() {
        let _ = window_state::save(&settings_file(app), &s);
    }
}

fn show_window(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn apply_mode(w: &WebviewWindow, s: &WindowSettings) -> Result<(), String> {
    let (width, height) = s.view_mode.size();
    w.set_size(LogicalSize::new(f64::from(width), f64::from(height)))
        .map_err(|e| e.to_string())?;
    w.set_always_on_top(s.effective_on_top())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_window_state(st: tauri::State<AppState>) -> Result<Value, String> {
    let s = st.win.lock().map_err(|e| e.to_string())?.clone();
    serde_json::to_value(s).map_err(|e| e.to_string())
}

/// Switch between the full window and the ~14% compact card. Nothing running is touched.
#[tauri::command]
fn set_view_mode(
    app: tauri::AppHandle,
    window: WebviewWindow,
    st: tauri::State<AppState>,
    mode: String,
) -> Result<(), String> {
    let mode = ViewMode::parse(&mode).ok_or("chế độ không hợp lệ")?;
    {
        let mut s = st.win.lock().map_err(|e| e.to_string())?;
        s.view_mode = mode;
        apply_mode(&window, &s)?;
    }
    persist(&app, &st);
    Ok(())
}

#[tauri::command]
fn set_always_on_top_pref(
    app: tauri::AppHandle,
    window: WebviewWindow,
    st: tauri::State<AppState>,
    on: bool,
) -> Result<(), String> {
    {
        let mut s = st.win.lock().map_err(|e| e.to_string())?;
        s.always_on_top = on;
        apply_mode(&window, &s)?;
    }
    persist(&app, &st);
    Ok(())
}

/// The `-` button: minimize to the taskbar, or hide to the tray when that option is on.
#[tauri::command]
fn minimize_window(window: WebviewWindow, st: tauri::State<AppState>) -> Result<(), String> {
    let tray = st.win.lock().map_err(|e| e.to_string())?.tray_on_minimize;
    if tray {
        window.hide().map_err(|e| e.to_string())
    } else {
        window.minimize().map_err(|e| e.to_string())
    }
}

/// The `×` button. A webview's own `window.close()` is not reliable inside Tauri.
#[tauri::command]
fn close_window(window: WebviewWindow) -> Result<(), String> {
    window.close().map_err(|e| e.to_string())
}

const TRAY_ID: &str = "ipplane";

/// Create or remove the system-tray icon so the preference takes effect immediately.
fn ensure_tray(app: &tauri::AppHandle, on: bool) -> Result<(), Box<dyn std::error::Error>> {
    use tauri::menu::{MenuBuilder, MenuItemBuilder};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    if !on {
        let _ = app.remove_tray_by_id(TRAY_ID);
        return Ok(());
    }
    if app.tray_by_id(TRAY_ID).is_some() {
        return Ok(());
    }
    let open = MenuItemBuilder::with_id("open", "Mở IppLane").build(app)?;
    let quit = MenuItemBuilder::with_id("quit", "Thoát").build(app)?;
    let menu = MenuBuilder::new(app).items(&[&open, &quit]).build()?;
    let mut tray = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .on_menu_event(|app, ev| match ev.id().as_ref() {
            "open" => show_window(app),
            "quit" => graceful_exit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, ev| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = ev
            {
                show_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

/// Saved straight to `window-state.json`; the tray icon appears or disappears at once.
#[tauri::command]
fn set_tray_on_minimize(
    app: tauri::AppHandle,
    st: tauri::State<AppState>,
    on: bool,
) -> Result<(), String> {
    st.win.lock().map_err(|e| e.to_string())?.tray_on_minimize = on;
    persist(&app, &st);
    ensure_tray(&app, on).map_err(|e| e.to_string())
}

/// Geo pools: hierarchy tree, issues (BLOCK vs WARN) and the GeoIP database banner.
#[tauri::command]
fn get_pools() -> Result<Value, String> {
    use ipplane_domain::geo_pools::{tree, Severity};
    let (pools, issues, banner) =
        ipplane_control_plane::pools::check(&root(), accounts_file().as_deref())?;
    let t: Vec<Value> = tree(&pools)
        .into_iter()
        .map(|c| {
            json!({ "country": c.country, "subdivisions": c.subdivisions.into_iter().map(|s| json!({
                "subdivision": s.subdivision,
                "cities": s.cities.into_iter().map(|x| json!({ "city": x.city, "pools": x.pools, "proxies": x.proxies })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>() })
        })
        .collect();
    let iss: Vec<Value> = issues
        .into_iter()
        .map(|i| {
            json!({
                "poolId": i.pool_id,
                "severity": if i.severity == Severity::Block { "block" } else { "warn" },
                "message": i.message,
            })
        })
        .collect();
    Ok(json!({ "banner": banner, "pools": pools.len(), "tree": t, "issues": iss }))
}

/// Dropdown data: every country, and the subdivisions known offline per country.
#[tauri::command]
fn pool_options() -> Value {
    use ipplane_domain::geo_pools::{countries, subdivisions};
    let subs: serde_json::Map<String, Value> = countries()
        .into_iter()
        .filter_map(|c| subdivisions(c).map(|s| (c.to_owned(), json!(s))))
        .collect();
    let presets: Vec<String> = std::fs::read_dir(root().join("presets"))
        .map(|d| {
            let mut v: Vec<String> = d
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let p = e.path();
                    (p.extension().is_some_and(|x| x == "yaml"))
                        .then(|| p.file_stem()?.to_str().map(str::to_owned))
                        .flatten()
                })
                .collect();
            v.sort();
            v
        })
        .unwrap_or_default();
    json!({ "countries": countries(), "subdivisions": subs, "presets": presets })
}

fn pool_incoming(req: &Value) -> Result<Vec<ipplane_domain::geo_pools::GeoPool>, String> {
    use ipplane_domain::geo_pools::{parse_pools, GeoPool, PoolProxy};
    let s = |k: &str| {
        req[k]
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    if let Some(name) = s("preset") {
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err("tên preset không hợp lệ".into());
        }
        let f = root().join("presets").join(format!("{name}.yaml"));
        let t = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        return parse_pools(&t);
    }
    Ok(vec![GeoPool {
        pool_id: s("poolId").ok_or("thiếu pool_id")?,
        country: s("country").ok_or("thiếu country")?,
        subdivision: s("subdivision"),
        city: s("city"),
        asn: req["asn"].as_u64().and_then(|n| u32::try_from(n).ok()),
        cidrs: req["cidrs"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
        proxies: req["proxies"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|p| {
                        Some(PoolProxy {
                            proxy: p["proxy"].as_str()?.trim().to_owned(),
                            resolved_ip: p["resolvedIp"]
                                .as_str()
                                .map(str::trim)
                                .filter(|v| !v.is_empty())
                                .map(str::to_owned),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }])
}

fn pool_plan(
    req: &Value,
) -> Result<(PathBuf, ipplane_control_plane::pools_edit::PoolPlan), String> {
    let file = accounts_file().unwrap_or_else(|| root().join("docs/accounts.yaml"));
    let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let plan = ipplane_control_plane::pools_edit::plan_merge(
        text.trim_start_matches('\u{feff}'),
        &pool_incoming(req)?,
    )?;
    Ok((file, plan))
}

fn pool_plan_json(
    file: &std::path::Path,
    p: &ipplane_control_plane::pools_edit::PoolPlan,
) -> Value {
    use ipplane_domain::geo_pools::Severity;
    json!({
        "file": file.display().to_string(),
        "added": p.added.iter().map(|a| a.pool_id.clone()).collect::<Vec<_>>(),
        "kept": p.kept,
        "totalAfter": p.total_after,
        "blocked": p.blocked(),
        "issues": p.issues.iter().map(|i| json!({
            "poolId": i.pool_id,
            "severity": if i.severity == Severity::Block { "block" } else { "warn" },
            "message": i.message,
        })).collect::<Vec<_>>(),
    })
}

/// Preview an add / preset sync: nothing is written.
#[tauri::command]
fn pool_preview(req: Value) -> Result<Value, String> {
    let (file, plan) = pool_plan(&req)?;
    Ok(pool_plan_json(&file, &plan))
}

/// Write an add / preset sync (backup + audit line); refused when the preview is blocked.
#[tauri::command]
fn pool_apply(req: Value) -> Result<Value, String> {
    let (file, plan) = pool_plan(&req)?;
    let action = if req["preset"].is_string() {
        "pool.sync"
    } else {
        "pool.add"
    };
    if action == "pool.add" && !plan.kept.is_empty() {
        return Err("pool_id đã tồn tại; dùng id khác".into());
    }
    let backup = ipplane_control_plane::pools_edit::apply(&root(), &file, action, &plan, now_ms())?;
    Ok(json!({ "backup": backup.display().to_string() }))
}

/// Full mode only: resize the window to hug its content (compact mode keeps its fixed size).
#[tauri::command]
fn fit_height(
    window: WebviewWindow,
    st: tauri::State<AppState>,
    height: f64,
) -> Result<(), String> {
    if st.win.lock().map_err(|e| e.to_string())?.view_mode != ViewMode::Full {
        return Ok(());
    }
    let h = window_state::fit_height(height);
    window
        .set_size(LogicalSize::new(
            f64::from(window_state::FULL.0),
            f64::from(h),
        ))
        .map_err(|e| e.to_string())
}

/// Opt in or out of partial runs (saved).
#[tauri::command]
fn set_partial_opt_in(
    app: tauri::AppHandle,
    st: tauri::State<AppState>,
    on: bool,
) -> Result<(), String> {
    PARTIAL.store(on, std::sync::atomic::Ordering::Relaxed);
    st.win.lock().map_err(|e| e.to_string())?.partial_opt_in = on;
    persist(&app, &st);
    Ok(())
}

/// One-switch ON: harvest/match what is missing, then start the engine (WFP + local gateways).
/// No question is ever asked; the outcome (and any reason it could not start) is returned for an
/// inline status line. Progress lines go out as `ipplane-progress` events.
#[tauri::command]
async fn auto_on(app: tauri::AppHandle, st: tauri::State<'_, AppState>) -> Result<Value, String> {
    let emit = {
        let app = app.clone();
        move |m: &str| {
            let _ = app.emit("ipplane-progress", m.to_owned());
        }
    };
    emit("Đang chuẩn bị proxy…");
    let accounts = accounts_file().unwrap_or_else(|| root().join("docs/accounts.yaml"));
    let lab_mode = lab();
    let app2 = app.clone();
    let rep = tauri::async_runtime::spawn_blocking(move || {
        ipplane_control_plane::autoon::prepare_real(&root(), &accounts, lab_mode, false, &|m| {
            let _ = app2.emit("ipplane-progress", m.to_owned());
        })
    })
    .await
    .map_err(|e| e.to_string())?;
    let mut notes: Vec<String> = Vec::new();
    let (assigned, unmatched) = match rep {
        Ok(r) => {
            notes.extend(r.notes);
            (r.assigned, r.unmatched)
        }
        Err(e) => {
            notes.push(format!("Chuẩn bị proxy lỗi: {e}"));
            (Vec::new(), Vec::new())
        }
    };
    emit("Đang bật WFP và cổng cục bộ…");
    let p = plan()?;
    let runnable = p
        .entries
        .iter()
        .filter(|e| e.state == PlanState::Active && e.issues.is_empty())
        .count();
    if runnable == 0 {
        let why = if p.entries.iter().all(|e| e.state == PlanState::Sample) {
            "Chưa có tài khoản thật: trỏ file tài khoản ở Nâng cao (hoặc bật chế độ thử)."
        } else {
            "Chưa có tài khoản nào có proxy sống: nhập Subscription URL ở Nâng cao."
        };
        return Ok(json!({ "ok": false, "message": why, "notes": notes }));
    }
    start(&st)?;
    let ports = {
        let mut g = st.engine.lock().map_err(|e| e.to_string())?;
        match g.as_mut() {
            Some(e) => serde_json::from_str::<Value>(&e.call("snapshot")?)
                .ok()
                .map(|v| v["accounts"].clone()),
            None => None,
        }
    };
    let _ = ports;
    Ok(json!({
        "ok": true,
        "running": runnable,
        "excluded": p.entries.iter().filter(|e| matches!(e.state, PlanState::Excluded(_))).count(),
        "assigned": assigned.len(),
        "unmatched": unmatched.len(),
        "notes": notes,
    }))
}

/// Advanced: the paid subscription URL(s), lab mode and the DB-IP attribution text.
#[tauri::command]
fn get_advanced() -> Value {
    let s = ipplane_control_plane::harvest::load_sources(&root());
    json!({
        // shown masked: the URL may carry a token
        "subscriptions": s.paid.iter().map(|u| ipplane_control_plane::harvest::mask_url(u)).collect::<Vec<_>>(),
        "hasSubscription": !s.paid.is_empty(),
        "lab": lab(),
        "attribution": "IP geolocation by DB-IP.com (CC BY 4.0), https://db-ip.com",
    })
}

/// Save the paid subscription URL (replaces the list). An empty string clears it.
#[tauri::command]
fn set_subscription(url: String) -> Result<(), String> {
    let mut s = ipplane_control_plane::harvest::load_sources(&root());
    let u = url.trim();
    if !u.is_empty() && !(u.starts_with("http://") || u.starts_with("https://")) {
        return Err("Subscription URL phải bắt đầu bằng http:// hoặc https://".into());
    }
    s.paid = if u.is_empty() {
        Vec::new()
    } else {
        vec![u.to_owned()]
    };
    ipplane_control_plane::harvest::save_sources(&root(), &s)
}

/// Turn the lab mode on/off (saved). Lab = sample accounts + public proxies, warning banner.
#[tauri::command]
fn set_lab(app: tauri::AppHandle, st: tauri::State<AppState>, on: bool) -> Result<(), String> {
    LAB.store(on, std::sync::atomic::Ordering::Relaxed);
    st.win.lock().map_err(|e| e.to_string())?.lab = on;
    persist(&app, &st);
    Ok(())
}

/// Turn the logged DNS resolution on or off (saved).
#[tauri::command]
fn set_auto_dns(app: tauri::AppHandle, st: tauri::State<AppState>, on: bool) -> Result<(), String> {
    AUTO_DNS.store(on, std::sync::atomic::Ordering::Relaxed);
    st.win.lock().map_err(|e| e.to_string())?.auto_dns = on;
    persist(&app, &st);
    Ok(())
}

/// Preflight: what turning ON would do (same JSON as `ipplane preflight --json`).
#[tauri::command]
fn preflight() -> Result<Value, String> {
    ipplane_control_plane::pool_ops::preflight_json(
        &root(),
        accounts_file().as_deref(),
        &resolve_system,
        partial(),
        lab(),
    )
}

fn match_lines_json(lines: &[ipplane_control_plane::pool_ops::MatchLine]) -> Vec<Value> {
    use ipplane_domain::proxy_pool::MatchAction;
    lines
        .iter()
        .map(|l| {
            let (action, detail) = match &l.row.action {
                MatchAction::Assign { .. } => ("assign", l.proxy.clone().unwrap_or_default()),
                MatchAction::KeepSticky => ("keep", "proxy đã ghim còn sống".to_owned()),
                MatchAction::Skip(w) => ("skip", w.clone()),
                MatchAction::NoProxy => ("none", format!("không có proxy {} còn sống và chưa dùng", l.row.region)),
                MatchAction::NeedsConfirm { .. } => ("confirm", format!("proxy cũ đã chết, đề xuất {}", l.proxy.clone().unwrap_or_default())),
            };
            json!({ "account": l.row.account, "region": l.row.region, "action": action, "detail": detail })
        })
        .collect()
}

fn accounts_path() -> PathBuf {
    accounts_file().unwrap_or_else(|| root().join("docs/accounts.yaml"))
}

/// "Kiểm tra pool": probe the manifest now, then preview the auto-match (nothing is written).
#[tauri::command]
fn pool_match_preview() -> Result<Value, String> {
    use ipplane_control_plane::pool_ops as ops;
    let entries = ops::load_manifest(&root())?;
    let res = ops::probe_all(&entries, 8, std::time::Duration::from_secs(3));
    ops::save_health(&root(), &res)?;
    let alive = ops::load_health(&root());
    let (_, _, lines) = ops::plan(&root(), &accounts_path(), &alive, lab())?;
    Ok(json!({
        "proxies": entries.len(),
        "alive": alive.len(),
        "lines": match_lines_json(&lines),
        "file": accounts_path().display().to_string(),
    }))
}

/// Write the match (backup `.bak`, audit, sticky); `rematch` also replaces dead sticky proxies.
#[tauri::command]
fn pool_match_apply(rematch: bool) -> Result<Value, String> {
    use ipplane_control_plane::pool_ops as ops;
    let alive = ops::load_health(&root());
    let (_, proxies, lines) = ops::plan(&root(), &accounts_path(), &alive, lab())?;
    let r = ops::apply(&root(), &accounts_path(), &lines, &proxies, rematch)?;
    Ok(json!({ "changed": r.changed, "backup": r.backup.display().to_string() }))
}

/// Restore the latest `.bak` of the accounts file.
#[tauri::command]
fn pool_match_rollback() -> Result<(), String> {
    ipplane_control_plane::pool_ops::rollback_bak(&accounts_path())
}

/// Turn the fleet off, remove every IppLane WFP/pf rule, tell the window, then exit. Used by
/// the × button, the tray "Thoát" item and any quit while the fleet is ON.
fn graceful_exit(app: &tauri::AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        let was_on = app.try_state::<AppState>().is_some_and(|st| is_on(&st));
        if was_on {
            if let Some(st) = app.try_state::<AppState>() {
                let _ = stop(&st);
            }
            let _ = std::process::Command::new(tool("ipplane-diag"))
                .args([
                    if cfg!(target_os = "macos") {
                        "--pf-cleanup"
                    } else {
                        "--wfp-cleanup"
                    },
                    "--force",
                ])
                .status();
            let _ = app.emit("ipplane-toast", "Đã tắt VPN và dọn WFP");
            std::thread::sleep(std::time::Duration::from_millis(1400));
        }
        app.exit(0);
    });
}

/// Choose the accounts file (empty = back to `docs/accounts.yaml`). It must exist and parse.
#[tauri::command]
fn set_accounts_file(
    app: tauri::AppHandle,
    st: tauri::State<AppState>,
    path: String,
) -> Result<(), String> {
    let p = path.trim().trim_matches('"');
    let chosen = if p.is_empty() {
        None
    } else {
        Some(PathBuf::from(p))
    };
    if let Some(f) = &chosen {
        ipplane_domain::accounts_loader::load_accounts(f)
            .map_err(|e| format!("{}: {e}", f.display()))?;
    }
    *ACCOUNTS_FILE.lock().map_err(|e| e.to_string())? = chosen.clone();
    st.win.lock().map_err(|e| e.to_string())?.accounts_file =
        chosen.map(|f| f.to_string_lossy().into_owned());
    persist(&app, &st);
    Ok(())
}

/// Background TCP health of the proxy manifest: every 15 s while starting up (first minute),
/// then every 60 s; after failures the wait doubles up to 5 minutes. At most 8 connects at once.
/// Self-healing while the fleet is ON: when a proxy in use died, find a replacement (harvest if
/// short, then `rematch`), write it with `.bak` + audit and reload only the accounts that changed.
/// F4 / locked accounts are never touched (the matcher skips them). No dialog, no question.
fn self_heal(app: &tauri::AppHandle) {
    let Some(st) = app.try_state::<AppState>() else {
        return;
    };
    if !st.engine.lock().map(|g| g.is_some()).unwrap_or(false) {
        return;
    }
    let alive = ipplane_control_plane::pool_ops::load_health(&root());
    let Ok((_, _, lines)) =
        ipplane_control_plane::pool_ops::plan(&root(), &accounts_path(), &alive, lab())
    else {
        return;
    };
    use ipplane_domain::proxy_pool::MatchAction;
    if !lines.iter().any(|l| {
        matches!(
            l.row.action,
            MatchAction::NeedsConfirm { .. } | MatchAction::Assign { .. }
        )
    }) {
        return;
    }
    let Ok(rep) = ipplane_control_plane::autoon::prepare_real(
        &root(),
        &accounts_path(),
        lab(),
        true,
        &|_| {},
    ) else {
        return;
    };
    if rep.assigned.is_empty() {
        return;
    }
    if let Ok(mut g) = st.engine.lock() {
        if let Some(e) = g.as_mut() {
            for id in &rep.assigned {
                let _ = e.call(&format!("reload-account {id}"));
            }
        }
    }
    let _ = app.emit(
        "ipplane-toast",
        format!("Đã tự thay proxy cho {} tài khoản", rep.assigned.len()),
    );
}

fn start_health_thread(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        use ipplane_control_plane::pool_ops as ops;
        let started = std::time::Instant::now();
        let mut fails = 0u32;
        loop {
            let entries = ops::load_manifest(&root()).unwrap_or_default();
            let mut any_up = entries.is_empty();
            if !entries.is_empty() {
                let res = ops::probe_all(&entries, 8, std::time::Duration::from_secs(3));
                any_up = res.values().any(Option::is_some);
                let _ = ops::save_health(&root(), &res);
                self_heal(&app);
            }
            fails = if any_up { 0 } else { (fails + 1).min(5) };
            let base = if started.elapsed() < std::time::Duration::from_secs(60) {
                15
            } else {
                60
            };
            let wait = (base * 2u64.pow(fails)).min(300);
            std::thread::sleep(std::time::Duration::from_secs(wait));
        }
    });
}

/// One step of the watchdog: notice a dead or hung engine, and restart it when due.
fn supervise(
    st: &AppState,
    launch: &dyn Fn(&[String]) -> Result<Engine, String>,
    toast: &dyn Fn(String),
) -> Result<(), String> {
    let tell = |c: Crash, why: &str| match c {
        Crash::Retry { attempt, max } => toast(format!(
            "Engine IppLane dừng ({why}). Tự bật lại lần {attempt}/{max}…"
        )),
        Crash::GaveUp => toast("Engine IppLane dừng liên tục, đã ngừng tự bật lại.".into()),
        Crash::Ignored => {}
    };
    let lost = {
        let mut g = st.engine.lock().map_err(|e| e.to_string())?;
        if g.as_mut().is_some_and(|e| !e.is_alive()) {
            let last = g.as_ref().and_then(Engine::last_error);
            let why = last.map_or_else(
                || "tiến trình ipplane run chết hoặc treo".to_owned(),
                |l| format!("tiến trình ipplane run chết hoặc treo: {l}"),
            );
            let c = st
                .sup
                .lock()
                .map_err(|e| e.to_string())?
                .crashed(std::time::Instant::now(), &why);
            Some((g.take(), c, why))
        } else {
            None
        }
    };
    if let Some((engine, c, why)) = lost {
        drop(engine); // kills a hung process and waits, outside the lock
        tell(c, &why);
    }
    let due = |st: &AppState| -> Result<Option<(u64, Vec<String>)>, String> {
        let sup = st.sup.lock().map_err(|e| e.to_string())?;
        Ok(sup
            .due(std::time::Instant::now())
            .map(|epoch| (epoch, sup.dead().to_vec())))
    };
    if due(st)?.is_none() {
        return Ok(());
    }
    let _one = st.starting.lock().map_err(|e| e.to_string())?;
    let Some((epoch, dead)) = due(st)? else {
        return Ok(()); // the operator acted while we waited
    };
    match launch(&dead) {
        Ok(e) => {
            let mut g = st.engine.lock().map_err(|e| e.to_string())?;
            if st.sup.lock().map_err(|e| e.to_string())?.restarted(epoch) {
                *g = Some(e);
                drop(g);
                toast("Đã tự bật lại engine, đang kiểm tra proxy…".into());
            } else {
                drop(g);
                let _ = e.stop();
            }
        }
        Err(why) => {
            let c = st
                .sup
                .lock()
                .map_err(|e| e.to_string())?
                .crashed(std::time::Instant::now(), &why);
            tell(c, "không khởi động được");
        }
    }
    Ok(())
}

/// What to tell the operator about accounts the engine isolated by itself, in one message.
fn isolation_toast(events: &[EngineEvent]) -> Option<String> {
    let ids: Vec<&str> = events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::Line(l) => l.strip_prefix("isolated ")?.split_whitespace().next(),
            EngineEvent::Down => None,
        })
        .collect();
    let more = ids.len().saturating_sub(5);
    (!ids.is_empty()).then(|| {
        format!(
            "Đã tự cách ly {} tài khoản vì proxy lỗi kéo dài: {}{}",
            ids.len(),
            ids[..ids.len() - more].join(", "),
            if more > 0 { ", …" } else { "" }
        )
    })
}

/// One turn of the watchdog: wait for an engine event (at most `idle`), then supervise. The UI
/// is told to reload whenever something happened, so a dead engine never keeps a green light.
fn watch(
    st: &AppState,
    rx: &Receiver<EngineEvent>,
    idle: std::time::Duration,
    launch: &dyn Fn(&[String]) -> Result<Engine, String>,
    toast: &dyn Fn(String),
    changed: &dyn Fn(),
) -> Result<(), String> {
    let mut events: Vec<EngineEvent> = rx.recv_timeout(idle).into_iter().collect();
    events.extend(rx.try_iter());
    if let Some(m) = isolation_toast(&events) {
        toast(m);
    }
    let epoch = || st.sup.lock().map(|s| s.epoch()).map_err(|e| e.to_string());
    let before = epoch()?;
    let r = supervise(st, launch, toast);
    if !events.is_empty() || epoch()? != before {
        changed();
    }
    r
}

fn start_supervisor_thread(app: tauri::AppHandle, rx: Receiver<EngineEvent>) {
    std::thread::spawn(move || loop {
        let Some(st) = app.try_state::<AppState>() else {
            std::thread::sleep(std::time::Duration::from_secs(1));
            continue;
        };
        let _ = watch(
            &st,
            &rx,
            std::time::Duration::from_secs(1),
            &|dead| launch(dead, st.events.clone()),
            &|m| {
                let _ = app.emit("ipplane-toast", m);
            },
            &|| {
                let _ = app.emit("ipplane-changed", ());
            },
        );
    });
}

/// Accounts in service in an engine snapshot, with the local port their browser uses.
fn verify_targets(v: &Value) -> Vec<Target> {
    v["accounts"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|x| x["state"] == "Active" && x["blocked"] != true)
                .filter_map(|x| {
                    Some(Target {
                        id: x["id"].as_str()?.to_owned(),
                        endpoint: x["endpoint"].as_str()?.to_owned(),
                        port: u16::try_from(x["localPort"].as_u64()?).ok()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Let the engine's state machine weigh a check, unless it was made through another engine.
fn report_check(st: &AppState, epoch: u64, id: &str, result: &str) {
    if let Ok(mut g) = st.engine.lock() {
        if st.sup.lock().is_ok_and(|s| s.epoch() == epoch) {
            if let Some(e) = g.as_mut() {
                let _ = e.call(&format!("probe {id} {result}"));
            }
        }
    }
}

/// One round of proxy checks. Asking the engine for its snapshot is also what exposes a hang.
fn verify_round(st: &AppState) -> Result<(), String> {
    let Some((epoch, v)) = engine_snapshot(st)? else {
        return Ok(());
    };
    let due = st.checks.lock().map_err(|e| e.to_string())?.due(
        epoch,
        &verify_targets(&v),
        std::time::Instant::now(),
    );
    for chunk in due.chunks(verify::PARALLEL) {
        std::thread::scope(|s| {
            for t in chunk {
                s.spawn(move || {
                    let result = check_local_port(t.port, verify::TIMEOUT);
                    let ok = result != Check::Failed;
                    if let Ok(mut c) = st.checks.lock() {
                        c.record(epoch, t, ok, std::time::Instant::now());
                    }
                    let word = match result {
                        Check::Passed(_) => "ok",
                        Check::Throttled(_) => "throttle",
                        Check::Failed => "fail",
                    };
                    report_check(st, epoch, &t.id, word);
                });
            }
        });
        if st.sup.lock().map_err(|e| e.to_string())?.epoch() != epoch {
            break;
        }
    }
    Ok(())
}

fn start_verify_thread(app: tauri::AppHandle) {
    std::thread::spawn(move || loop {
        if let Some(st) = app.try_state::<AppState>() {
            let _ = verify_round(&st);
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    });
}

fn setup_window(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let handle = app.handle().clone();
    let settings = window_state::load(&settings_file(&handle));
    if let Some(st) = app.try_state::<AppState>() {
        *st.win.lock().map_err(|e| e.to_string())? = settings.clone();
    }
    PARTIAL.store(
        settings.partial_opt_in,
        std::sync::atomic::Ordering::Relaxed,
    );
    AUTO_DNS.store(settings.auto_dns, std::sync::atomic::Ordering::Relaxed);
    LAB.store(settings.lab, std::sync::atomic::Ordering::Relaxed);
    start_health_thread(app.handle().clone());
    start_verify_thread(app.handle().clone());
    if let Some(f) = &settings.accounts_file {
        if let Ok(mut g) = ACCOUNTS_FILE.lock() {
            *g = Some(PathBuf::from(f));
        }
    }
    if let Some(w) = app.get_webview_window("main") {
        apply_mode(&w, &settings)?;
        if let (Some(x), Some(y)) = (settings.x, settings.y) {
            let monitors: Vec<window_state::Rect> = w
                .available_monitors()
                .unwrap_or_default()
                .iter()
                .map(|m| {
                    (
                        m.position().x,
                        m.position().y,
                        m.size().width,
                        m.size().height,
                    )
                })
                .collect();
            // window size in physical pixels (the logical size is scaled by the display)
            let size = w
                .outer_size()
                .map(|s| (s.width, s.height))
                .unwrap_or_else(|_| settings.view_mode.size());
            if window_state::is_visible((x, y), size, &monitors) {
                let (cx, cy) = window_state::clamp_into((x, y), size, &monitors);
                let _ = w.set_position(PhysicalPosition::new(cx, cy));
            }
        }
    }
    ensure_tray(&handle, settings.tray_on_minimize)?;
    Ok(())
}

fn on_window_event(window: &tauri::Window, event: &WindowEvent) {
    let app = window.app_handle();
    let Some(st) = app.try_state::<AppState>() else {
        return;
    };
    match event {
        WindowEvent::Moved(pos) if pos.x > -30_000 && pos.y > -30_000 => {
            // a minimized Windows window reports about -32000: never remember that
            if let Ok(mut s) = st.win.lock() {
                s.x = Some(pos.x);
                s.y = Some(pos.y);
            }
            persist(app, &st);
        }
        WindowEvent::CloseRequested { api, .. } => {
            persist(app, &st);
            // fleet ON: never just vanish. Auto OFF + cleanup + toast first, then exit.
            if is_on(&st) {
                api.prevent_close();
                graceful_exit(app);
            }
        }
        _ => {}
    }
}

fn main() {
    let (events, rx) = channel();
    tauri::Builder::default()
        .manage(AppState {
            engine: Mutex::new(None),
            starting: Mutex::new(()),
            sup: Mutex::new(Supervisor::default()),
            checks: Mutex::new(Checks::default()),
            win: Mutex::new(WindowSettings::default()),
            ping: Mutex::new(None),
            events,
            geo: Mutex::new(CachedLookup::new(GeoDb::load_from_root(&root()))),
            probes: Mutex::new(std::collections::HashMap::new()),
            last_edit: Mutex::new(None),
        })
        .setup(move |app| {
            setup_window(app)?;
            start_supervisor_thread(app.handle().clone(), rx);
            Ok(())
        })
        .on_window_event(on_window_event)
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            dry_run,
            apply,
            rollback,
            diagnostics,
            get_pool,
            edit_preview,
            edit_apply,
            edit_undo,
            probe_account,
            get_window_state,
            set_view_mode,
            set_always_on_top_pref,
            minimize_window,
            close_window,
            set_tray_on_minimize,
            set_accounts_file,
            set_partial_opt_in,
            auto_on,
            get_advanced,
            set_subscription,
            set_lab,
            set_auto_dns,
            preflight,
            pool_match_preview,
            pool_match_apply,
            pool_match_rollback,
            fit_height,
            get_pools,
            pool_options,
            pool_preview,
            pool_apply,
        ])
        .run(tauri::generate_context!())
        .expect("error while running IppLane app");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_sync_warns_below_100_accounts_and_names_the_fix() {
        let f = std::path::Path::new("C:/ProgramData/IppLane/docs/accounts.yaml");
        let five = source_notes("syncPreset", 5, f);
        assert!(five[0].contains("accounts.yaml") && five[0].contains("5 tài khoản"));
        assert!(five[1].contains("ít hơn 100") && five[1].contains("ipplane accounts sample"));
        assert_eq!(
            source_notes("syncPreset", 100, f).len(),
            1,
            "no warning at 100"
        );
        assert_eq!(
            source_notes("toggleFleet", 5, f).len(),
            1,
            "other actions never warn"
        );
    }

    fn state(engine: Option<Engine>) -> AppState {
        AppState {
            engine: Mutex::new(engine),
            starting: Mutex::new(()),
            sup: Mutex::new(Supervisor::default()),
            checks: Mutex::new(Checks::default()),
            win: Mutex::new(WindowSettings::default()),
            ping: Mutex::new(None),
            events: channel().0,
            geo: Mutex::new(CachedLookup::new(GeoDb::load_from_root(
                std::path::Path::new("no/such/dir"),
            ))),
            probes: Mutex::new(std::collections::HashMap::new()),
            last_edit: Mutex::new(None),
        }
    }

    #[test]
    fn only_accounts_in_service_with_a_local_port_are_checked() {
        let v = json!({ "accounts": [
            { "id": "a", "endpoint": "1.2.3.4:1", "state": "Active", "blocked": false, "localPort": 17080 },
            { "id": "b", "endpoint": "1.2.3.4:2", "state": "Quarantined", "blocked": true, "localPort": 17081 },
            { "id": "c", "endpoint": "1.2.3.4:3", "state": "Active", "blocked": false, "localPort": null },
            { "id": "d", "endpoint": "1.2.3.4:4", "state": "Active", "blocked": true, "localPort": 17083 },
        ]});
        let ids: Vec<String> = verify_targets(&v).into_iter().map(|t| t.id).collect();
        assert_eq!(ids, ["a"]);
    }

    #[test]
    fn proofs_count_per_group_and_only_for_the_current_engine() {
        let st = state(None);
        let t = Target {
            id: "a".into(),
            endpoint: "1.2.3.4:1".into(),
            port: 1,
        };
        let now = std::time::Instant::now();
        {
            let mut c = st.checks.lock().unwrap();
            c.due(7, &[], now);
            c.record(7, &t, true, now);
        }
        let count = |epoch, blocked| {
            let mut rows = [AccountRow {
                id: "a".into(),
                group: "ig".into(),
                region: "US".into(),
                endpoint: "1.2.3.4:1".into(),
                ip: None,
                state: "Active".into(),
                blocked,
                locked: false,
                detected: None,
                verdict: "unknown".into(),
                source: "db".into(),
                asn: None,
                plan_state: "active".into(),
                exclude_reason: None,
                proof: "unknown".into(),
            }];
            let mut groups = [Group {
                name: "ig".into(),
                accounts: 1,
                active: 1,
                verified: 0,
            }];
            apply_proofs(&st, epoch, &mut rows, &mut groups).unwrap();
            (groups[0].verified, rows[0].proof.clone())
        };
        assert_eq!(count(7, false), (1, "passed".into()));
        assert_eq!(count(8, false), (0, "unknown".into()), "engine replaced");
        assert_eq!(count(7, true), (0, "unknown".into()), "lane blocked");
    }

    /// The whole path with a real child process: it dies, the state drops at once, a new process
    /// takes over with the quarantined accounts still out of service.
    #[cfg(unix)]
    #[test]
    fn a_dying_engine_is_replaced_and_repeated_deaths_end_the_attempts() {
        use engine::fake_tests::{fake, ECHO};
        let st = state(Some(fake("sup-first", ECHO).unwrap()));
        {
            let mut sup = st.sup.lock().unwrap();
            sup.started();
            sup.set_dead(vec!["fb_1".into()]);
        }
        let toasts = Mutex::new(Vec::<String>::new());
        let toast = |m: String| toasts.lock().unwrap().push(m);
        let asked = Mutex::new(Vec::<Vec<String>>::new());
        let relaunch = |dead: &[String]| {
            asked.lock().unwrap().push(dead.to_vec());
            fake("sup-next", ECHO)
        };
        let engine_is = |up: bool| st.engine.lock().unwrap().is_some() == up;
        let die = || {
            let mut g = st.engine.lock().unwrap();
            assert!(g.as_mut().unwrap().call("die").is_err());
        };

        supervise(&st, &relaunch, &toast).unwrap();
        assert!(engine_is(true) && toasts.lock().unwrap().is_empty());

        let epoch = st.sup.lock().unwrap().epoch();
        die();
        supervise(&st, &relaunch, &toast).unwrap();
        assert!(engine_is(false), "a dead engine is removed at once");
        assert_ne!(st.sup.lock().unwrap().epoch(), epoch, "old proofs are void");
        assert!(engine_snapshot(&st).unwrap().is_none());

        let t = std::time::Instant::now();
        while engine_is(false) && t.elapsed() < std::time::Duration::from_secs(10) {
            supervise(&st, &relaunch, &toast).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(engine_is(true), "restarted after the pause");
        assert_eq!(*asked.lock().unwrap(), [vec!["fb_1".to_owned()]]);
        assert!(toasts.lock().unwrap()[0].contains("1/5"));

        // four more crashes use up the budget, the next one ends it
        for _ in 0..4 {
            let now = std::time::Instant::now();
            st.sup.lock().unwrap().crashed(now, "x");
        }
        die();
        supervise(&st, &relaunch, &toast).unwrap();
        assert!(engine_is(false) && !is_on(&st));
        assert!(st.sup.lock().unwrap().fault().is_some());
        assert_eq!(asked.lock().unwrap().len(), 1, "no further attempt");
    }

    /// The stale green light: from the death of the process to the UI being told.
    #[cfg(unix)]
    #[test]
    fn a_death_reaches_the_ui_well_under_a_second() {
        use engine::fake_tests::fake_with;
        let (tx, rx) = channel();
        let body = "echo 'ipplane: running'; sleep 0.3; echo 'mất quyền WFP' >&2; exit 3";
        let st = state(Some(fake_with("push", body, &tx).unwrap()));
        st.sup.lock().unwrap().started();
        let toasts = Mutex::new(Vec::<String>::new());
        let told = Mutex::new(0);
        let t = std::time::Instant::now();
        watch(
            &st,
            &rx,
            std::time::Duration::from_secs(20),
            &|_| Err("not yet".into()),
            &|m| toasts.lock().unwrap().push(m),
            &|| *told.lock().unwrap() += 1,
        )
        .unwrap();
        assert!(t.elapsed() < std::time::Duration::from_millis(1_300));
        assert_eq!(*told.lock().unwrap(), 1);
        assert!(
            st.engine.lock().unwrap().is_none(),
            "nothing left to look green"
        );
        assert!(toasts.lock().unwrap()[0].contains("mất quyền WFP"));
    }

    #[test]
    fn accounts_isolated_together_give_one_message() {
        let line = |s: &str| EngineEvent::Line(s.into());
        assert_eq!(
            isolation_toast(&[EngineEvent::Down, line("error: x")]),
            None
        );
        let m = isolation_toast(&[line("isolated a Failover"), line("isolated b Quarantined")]);
        assert!(m
            .unwrap()
            .ends_with("cách ly 2 tài khoản vì proxy lỗi kéo dài: a, b"));
        let many: Vec<_> = (0..9)
            .map(|i| line(&format!("isolated a{i} Failover")))
            .collect();
        assert!(isolation_toast(&many).unwrap().ends_with("a4, …"));
    }

    #[cfg(unix)]
    #[test]
    fn a_check_is_reported_only_to_the_engine_it_was_made_through() {
        use engine::fake_tests::fake;
        let log = std::env::temp_dir().join(format!("ipplane-probe-{}", std::process::id()));
        let body = format!(
            "echo 'ipplane: running'; while read -r l; do echo \"$l\" >> '{}'; echo ok; done",
            log.display()
        );
        let st = state(Some(fake("probe", &body).unwrap()));
        let epoch = st.sup.lock().unwrap().epoch();
        report_check(&st, epoch + 1, "old", "fail");
        report_check(&st, epoch, "ig_1", "fail");
        let got = std::fs::read_to_string(&log).unwrap();
        let _ = std::fs::remove_file(&log);
        assert_eq!(got, "probe ig_1 fail\n");
    }

    #[test]
    fn turning_off_while_a_restart_is_pending_cancels_it() {
        let st = state(None);
        st.sup.lock().unwrap().started();
        st.sup
            .lock()
            .unwrap()
            .crashed(std::time::Instant::now(), "x");
        assert!(is_on(&st), "closing the window must still clean up");
        stop(&st).unwrap();
        assert!(!is_on(&st));
    }
}
