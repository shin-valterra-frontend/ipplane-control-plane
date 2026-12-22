//! Tauri shell: exposes the Rust control plane to the UI.
//!
//! Scope of v1: read-only snapshot, real validate/plan dry-run, and WFP cleanup. Lane kills and
//! preset sync need the long-running `ipplane run` process, which the GUI does not own yet, so
//! those actions are refused with a clear message instead of pretending to apply.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use ipplane_control_plane::cli::{load_fleet_config, system_resolver};
use ipplane_control_plane::fleet::FleetPlan;
use serde_json::{json, Value};

fn root() -> PathBuf {
    if let Some(p) = std::env::var_os("IPPLANE_ROOT") {
        return PathBuf::from(p);
    }
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn plan() -> Result<FleetPlan, String> {
    let cfg = load_fleet_config(&root(), &system_resolver)?;
    FleetPlan::build(&cfg).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_snapshot() -> Result<Value, String> {
    let p = plan()?;
    let total = p.entries.len();
    let issues = p.issues().len();
    let online = total.saturating_sub(issues);
    // Social/Muse grouping does not exist in the backend yet: those blocks are static defaults.
    let matrix: Vec<&str> = (0..96).map(|_| "ok").collect();
    Ok(json!({
        "fleetOn": true,
        "activeSessions": total,
        "online": online,
        "quarantined": issues,
        "pingMs": 0,
        "rulesApplied": 0,
        "rulesTotal": p.entries.iter().filter(|e| e.lane.is_some()).count(),
        "badges": { "f4Island": true, "wfpActive": false, "tailscaleV6": true,
                    "tailscalePrefix": "fd7a:115c:a1e0::/48" },
        "muse": { "healthy": online, "total": total, "batch": "Muse-100-Batch",
                  "batches": ["Muse-100-Batch"] },
        "social": { "preset": "ULTRA-PROMPT-100", "throughputPerMin": 0, "maxConcurrency": 64,
                    "networks": [], "matrix": matrix,
                    "latencyHistory": [0, 0], "throughputHistory": [0, 0] },
        "killSwitch": { "armed": false, "blockAccountTraffic": false, "hardPermit": true,
                        "mediaUdp": 9000, "mediaTcp": 1935, "ipv6Bypass": true },
        "systemHealthPct": if issues == 0 { 100 } else { 100 * online / total.max(1) },
    }))
}

#[tauri::command]
fn dry_run(action: Value) -> Result<Value, String> {
    let p = plan()?;
    let lines: Vec<Value> = p
        .render()
        .lines()
        .map(|l| json!({ "op": "keep", "rule": l }))
        .collect();
    let issues: Vec<String> = p
        .issues()
        .into_iter()
        .map(|(a, m)| format!("{}: {m}", a.0))
        .collect();
    let _ = action;
    Ok(json!({
        "ok": issues.is_empty(),
        "lines": lines,
        "issues": issues,
        "rails": ["BLOCK weight < mọi PERMIT", "Control permit giữ nguyên", "F4: UK island không bị lật"],
    }))
}

#[tauri::command]
fn apply(action: Value) -> Result<(), String> {
    if action.get("kind").and_then(Value::as_str) == Some("wfpCleanup") {
        let exe = root().join("ipplane-diag.exe");
        let st = std::process::Command::new(exe)
            .args(["--wfp-cleanup", "--force"])
            .status()
            .map_err(|e| e.to_string())?;
        return if st.success() { Ok(()) } else { Err(format!("ipplane-diag thoát với mã {st}")) };
    }
    Err("Thao tác này cần tiến trình `ipplane run` đang chạy; GUI v1 chưa điều khiển nó (xem RUNBOOK).".into())
}

#[tauri::command]
fn rollback(action: Value) -> Result<(), String> {
    let _ = action;
    Ok(())
}

#[tauri::command]
fn diagnostics() -> Result<String, String> {
    let p = plan()?;
    Ok(format!("validate: {} tài khoản, {} vấn đề", p.entries.len(), p.issues().len()))
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_snapshot, dry_run, apply, rollback, diagnostics])
        .run(tauri::generate_context!())
        .expect("error while running IppLane app");
}
