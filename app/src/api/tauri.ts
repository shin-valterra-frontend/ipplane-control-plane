import { invoke } from "@tauri-apps/api/core";
import type { DryRunResult, FleetApi, FleetSnapshot, PendingAction } from "./types";

/** Thin bridge to the Rust commands in src-tauri. */
export class TauriApi implements FleetApi {
  getSnapshot() { return invoke<FleetSnapshot>("get_snapshot"); }
  dryRun(action: PendingAction) { return invoke<DryRunResult>("dry_run", { action }); }
  apply(action: PendingAction) { return invoke<void>("apply", { action }); }
  rollback(action: PendingAction) { return invoke<void>("rollback", { action }); }
  diagnostics() { return invoke<string>("diagnostics"); }
}
