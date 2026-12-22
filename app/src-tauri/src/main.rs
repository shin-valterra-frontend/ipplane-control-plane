//! Tauri shell: exposes the Rust control plane to the UI.
//!
//! The fleet "engine" is a child `ipplane run` process (needs Administrator for WFP). The GUI
//! starts and stops it, reads `snapshot` from it, and sends `check` lines for quarantine retries.
//! Global BLOCK of all account traffic does not exist in the backend and is refused.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod mapping;
mod probe;

use std::path::PathBuf;
use std::sync::Mutex;

use ipplane_control_plane::cli::{load_fleet_config, system_resolver};
use ipplane_control_plane::fleet::{proxy_endpoint, FleetPlan};
use serde_json::{json, Value};

use engine::Engine;
use mapping::{to_ui, AccountRow, Group, Inputs};

struct AppState {
    engine: Mutex<Option<Engine>>,
    /// Last proxy latency probe: when, and the median in ms.
    ping: Mutex<Option<(std::time::Instant, Option<u32>)>>,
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

fn root() -> PathBuf {
    std::env::var_os("IPPLANE_ROOT").map_or_else(exe_dir, PathBuf::from)
}

/// `ipplane.exe` on Windows, `ipplane` elsewhere.
fn tool(name: &str) -> PathBuf {
    let name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let dir = std::env::var_os("IPPLANE_BIN").map_or_else(exe_dir, PathBuf::from);
    dir.join(name)
}

fn plan() -> Result<FleetPlan, String> {
    let cfg = load_fleet_config(&root(), &system_resolver)?;
    FleetPlan::build(&cfg).map_err(|e| e.to_string())
}

fn plan_groups(p: &FleetPlan) -> Vec<Group> {
    let mut map = std::collections::BTreeMap::<String, Group>::new();
    for e in &p.entries {
        let name = e
            .account
            .group
            .clone()
            .unwrap_or_else(|| "ungrouped".into());
        let g = map.entry(name.clone()).or_insert(Group {
            name,
            accounts: 0,
            active: 0,
        });
        g.accounts += 1;
        if e.issues.is_empty() {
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
        })
        .collect()
}

fn snapshot_json(st: &AppState) -> Result<Value, String> {
    let p = plan()?;
    let rules_total =
        u32::try_from(p.entries.iter().filter(|e| e.lane.is_some()).count()).unwrap_or(0);
    let live: Option<Value> = {
        let mut g = st.engine.lock().map_err(|e| e.to_string())?;
        match g.as_mut() {
            Some(e) => Some(serde_json::from_str(&e.call("snapshot")?).map_err(|e| e.to_string())?),
            None => None,
        }
    };
    if let Some(v) = live {
        let groups: Vec<Group> = v["groups"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|g| Group {
                        name: g["group"].as_str().unwrap_or("?").to_owned(),
                        accounts: g["accounts"].as_u64().unwrap_or(0) as u32,
                        active: g["active"].as_u64().unwrap_or(0) as u32,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let rows: Vec<AccountRow> = v["accounts"]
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
                    })
                    .collect()
            })
            .unwrap_or_default();
        let ping = ping_ms(st, &rows);
        return Ok(to_ui(&Inputs {
            accounts: &rows,
            ping_ms: ping,
            running: true,
            armed: v["armed"].as_bool().unwrap_or(false),
            paused: v["paused"].as_bool().unwrap_or(false),
            groups: &groups,
            rules_total,
        }));
    }
    let rows = plan_rows(&p);
    let ping = ping_ms(st, &rows);
    Ok(to_ui(&Inputs {
        accounts: &rows,
        ping_ms: ping,
        running: false,
        armed: false,
        paused: false,
        groups: &plan_groups(&p),
        rules_total,
    }))
}

#[tauri::command]
fn get_snapshot(st: tauri::State<AppState>) -> Result<Value, String> {
    snapshot_json(&st)
}

#[tauri::command]
fn dry_run(action: Value) -> Result<Value, String> {
    let p = plan()?;
    let kind = action["kind"].as_str().unwrap_or("");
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
    match kind {
        "setBlock" if action["on"].as_bool() == Some(true) => {
            issues.push("Chặn toàn bộ lưu lượng tài khoản chưa có trong backend (chỉ khóa theo làn).".into());
        }
        "wfpCleanup" => lines.insert(0, json!({ "op": "remove", "rule": "ipplane-diag --wfp-cleanup --force (dừng ipplane run trước)" })),
        "retryQuarantine" => lines.insert(0, json!({ "op": "add", "rule": "check <tài khoản cách ly> clean (1 nhịp probation)" })),
        _ => {}
    }
    Ok(json!({
        "ok": issues.is_empty(),
        "lines": lines,
        "issues": issues,
        "rails": ["BLOCK weight < mọi PERMIT", "Control permit giữ nguyên", "F4: UK island không bị lật"],
    }))
}

fn start(st: &AppState) -> Result<(), String> {
    let mut g = st.engine.lock().map_err(|e| e.to_string())?;
    if g.is_none() {
        *g = Some(Engine::spawn(&tool("ipplane"), &root())?);
    }
    Ok(())
}

fn stop(st: &AppState) -> Result<(), String> {
    let e = st.engine.lock().map_err(|e| e.to_string())?.take();
    e.map_or(Ok(()), Engine::stop)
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
            let dead: Vec<String> = {
                let mut g = st.engine.lock().map_err(|e| e.to_string())?;
                match g.as_mut() {
                    Some(e) => {
                        let v: Value = serde_json::from_str(&e.call("snapshot")?)
                            .map_err(|e| e.to_string())?;
                        v["dead"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|d| d["id"].as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default()
                    }
                    None => Vec::new(),
                }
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

fn main() {
    tauri::Builder::default()
        .manage(AppState {
            engine: Mutex::new(None),
            ping: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            dry_run,
            apply,
            rollback,
            diagnostics
        ])
        .run(tauri::generate_context!())
        .expect("error while running IppLane app");
}
