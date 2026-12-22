import type { FleetApi } from "./types";
import { MockApi } from "./mock";

/** Real Tauri backend when running inside the shell, mock otherwise. */
export async function createApi(): Promise<FleetApi> {
  if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
    const { TauriApi } = await import("./tauri");
    return new TauriApi();
  }
  return new MockApi();
}
