import type { FleetSnapshot, Light } from "../api/types";

/** Only `green` (traffic went through a real proxy) may use the healthy color. */
export const LIGHT_COLOR: Record<Light, string> = {
  off: "var(--elevated-pill)",
  checking: "var(--warning)",
  green: "var(--healthy)",
  red: "var(--danger)",
};

/** Background of the fleet switch. */
export const switchColor = (s: FleetSnapshot | null) => LIGHT_COLOR[s?.light ?? "off"];

/** Color of an "n of m healthy" figure: never green for zero. */
export const countColor = (healthy: number) => (healthy > 0 ? "var(--healthy)" : "var(--text-3)");
