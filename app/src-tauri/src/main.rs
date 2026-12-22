//! Tauri shell: exposes the Rust control plane to the UI.
//!
//! The fleet "engine" is a child `ipplane run` process (needs Administrator for WFP). The GUI
//! starts and stops it, reads `snapshot` from it, and sends `check` lines for quarantine retries.
//! Global BLOCK of all account traffic does not exist in the backend and is refused.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod mapping;

use std::path::PathBuf;
use std::sync::Mutex;

use ipplane_control_plane::cli::{load_fleet_config, system_resolver};
use ipplane_control_plane::fleet::FleetPlan;
use serde_json::{json, Value};

use engine::Engine;
use mapping::{to_ui, Group, Inputs};

struct AppState {
    engine: Mutex<Option<Engine>>,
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

fn tool(name: &str) -> PathBuf {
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

fn snapshot_json(eng: &mut Option<Engine>) -> Result<Value, String> {
    let p = plan()?;
    let rules_total =
        u32::try_from(p.entries.iter().filter(|e| e.lane.is_some()).count()).unwrap_or(0);
    if let Some(e) = eng.as_mut() {
        let v: Value = serde_json::from_str(&e.call("snapshot")?).map_err(|e| e.to_string())?;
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
        return Ok(to_ui(&Inputs {
            running: true,
            armed: v["armed"].as_bool().unwrap_or(false),
            paused: v["paused"].as_bool().unwrap_or(false),
            groups: &groups,
            rules_total,
        }));
    }
    Ok(to_ui(&Inputs {
        running: false,
        armed: false,
        paused: false,
        groups: &plan_groups(&p),
        rules_total,
    }))
}

#[tauri::command]
fn get_snapshot(st: tauri::State<AppState>) -> Result<Value, String> {
    let mut g = st.engine.lock().map_err(|e| e.to_string())?;
    snapshot_json(&mut g)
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
        *g = Some(Engine::spawn(&tool("ipplane.exe"), &root())?);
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
            stop(&st)?;
            start(&st)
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
            let status = std::process::Command::new(tool("ipplane-diag.exe"))
                .args(["--wfp-cleanup", "--force"])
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
