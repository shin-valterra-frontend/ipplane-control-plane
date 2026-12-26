import { invoke } from "@tauri-apps/api/core";
import type {
  AdvancedView, AutoOnResult, DryRunResult, EditPayload, EditPreview, FleetApi, FleetSnapshot, PendingAction, PoolEntry,
  MatchPreview, PoolOptions, PoolPreview, PoolRequest, PoolsView, ProbeOutcome, ViewMode, WindowState,
} from "./types";

/** Thin bridge to the Rust commands in src-tauri. */
export class TauriApi implements FleetApi {
  getSnapshot() { return invoke<FleetSnapshot>("get_snapshot"); }
  dryRun(action: PendingAction) { return invoke<DryRunResult>("dry_run", { action }); }
  apply(action: PendingAction) { return invoke<void>("apply", { action }); }
  rollback(action: PendingAction) { return invoke<void>("rollback", { action }); }
  diagnostics() { return invoke<string>("diagnostics"); }
  getWindowState() { return invoke<WindowState>("get_window_state"); }
  setViewMode(mode: ViewMode) { return invoke<void>("set_view_mode", { mode }); }
  setAlwaysOnTop(on: boolean) { return invoke<void>("set_always_on_top_pref", { on }); }
  setTrayOnMinimize(on: boolean) { return invoke<void>("set_tray_on_minimize", { on }); }
  setAccountsFile(path: string) { return invoke<void>("set_accounts_file", { path }); }
  poolOptions() { return invoke<PoolOptions>("pool_options"); }
  poolPreview(req: PoolRequest) { return invoke<PoolPreview>("pool_preview", { req }); }
  poolApply(req: PoolRequest) { return invoke<{ backup: string }>("pool_apply", { req }); }
  getPools() { return invoke<PoolsView>("get_pools"); }
  setPartialOptIn(on: boolean) { return invoke<void>("set_partial_opt_in", { on }); }
  setAutoDns(on: boolean) { return invoke<void>("set_auto_dns", { on }); }
  autoOn() { return invoke<AutoOnResult>("auto_on"); }
  async onProgress(cb: (message: string) => void) {
    const { listen } = await import("@tauri-apps/api/event");
    return listen<string>("ipplane-progress", (e) => cb(e.payload));
  }
  getAdvanced() { return invoke<AdvancedView>("get_advanced"); }
  setSubscription(url: string) { return invoke<void>("set_subscription", { url }); }
  setLab(on: boolean) { return invoke<void>("set_lab", { on }); }
  poolMatchPreview() { return invoke<MatchPreview>("pool_match_preview"); }
  poolMatchApply(rematch: boolean) { return invoke<{ changed: string[]; backup: string }>("pool_match_apply", { rematch }); }
  poolMatchRollback() { return invoke<void>("pool_match_rollback"); }
  async onToast(cb: (message: string) => void) {
    const { listen } = await import("@tauri-apps/api/event");
    return listen<string>("ipplane-toast", (e) => cb(e.payload));
  }
  async onChanged(cb: () => void) {
    const { listen } = await import("@tauri-apps/api/event");
    return listen("ipplane-changed", () => cb());
  }
  fitHeight(height: number) { return invoke<void>("fit_height", { height }); }
  minimizeWindow() { return invoke<void>("minimize_window"); }
  closeWindow() { return invoke<void>("close_window"); }
  probeAccount(id: string) { return invoke<ProbeOutcome>("probe_account", { id }); }
  getPool() { return invoke<PoolEntry[]>("get_pool"); }
  editPreview(req: EditPayload) { return invoke<EditPreview>("edit_preview", { req }); }
  editApply(req: EditPayload) { return invoke<{ id: string; reloaded: boolean }>("edit_apply", { req }); }
  editUndo() { return invoke<{ id: string; reloaded: boolean }>("edit_undo"); }
}
