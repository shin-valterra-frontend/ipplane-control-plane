import { Maximize2, Minus, Pin, Shield, X } from "lucide-react";
import type { FleetSnapshot } from "../api/types";
import { vi } from "../i18n/vi";
import { switchColor } from "./light";

interface Props {
  snapshot: FleetSnapshot | null;
  pinned: boolean;
  onToggleFleet(on: boolean): void;
  onRestore(): void;
  onPin(on: boolean): void;
  onMinimize(): void;
  onClose(): void;
}

/** The ~14% card (340 x 256): status, sessions, quarantine count, quick switch, way back. */
export function CompactCard({ snapshot: s, pinned, onToggleFleet, onRestore, onPin, onMinimize, onClose }: Props) {
  const dot = (ok: boolean | undefined, color: string) => (
    <span className="dot" style={{ background: ok ? color : "var(--danger)" }} />
  );
  return (
    <section aria-label={vi.compactCard} data-layout="balanced" data-tauri-drag-region
      style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", height: "100%", padding: "2px 2px 4px" }}>
      <div data-tauri-drag-region style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <div data-tauri-drag-region style={{ width: 20, height: 20, borderRadius: 5, background: "var(--cyan)", display: "grid", placeItems: "center" }}>
          <Shield size={12} color="#04121c" />
        </div>
        <span data-tauri-drag-region style={{ fontSize: 13, fontWeight: 600, flex: 1 }}>IppLane</span>
        <button className="icon-btn" aria-label={vi.pin} aria-pressed={pinned} onClick={() => onPin(!pinned)}
          style={{ color: pinned ? "var(--cyan)" : undefined }}><Pin size={13} /></button>
        <button className="icon-btn" aria-label={vi.minimizeTaskbar} onClick={onMinimize}><Minus size={13} /></button>
        <button className="icon-btn" aria-label={vi.close} onClick={onClose}><X size={13} /></button>
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
        <span className="pill mono" style={{ padding: "0 8px", justifyContent: "center" }}>{dot(s?.badges.wfpActive, "var(--healthy)")}{s?.badges.backend ?? "WFP"} {s?.badges.wfpActive ? "ACTIVE" : "OFF"}</span>
        <span className="pill mono" style={{ padding: "0 8px", justifyContent: "center" }}>{dot(s?.badges.tailscaleV6, "var(--tailscale)")}TAILSCALE v6</span>
      </div>
      <div style={{ display: "flex", gap: 24, alignItems: "flex-end", padding: "0 4px" }}>
        <div>
          <div className="mono" style={{ fontSize: 28, fontWeight: 700, lineHeight: 1 }}>{s?.activeSessions ?? "—"}</div>
          <div className="label">{vi.activeSessions}</div>
        </div>
        <div>
          <div className="mono" style={{ fontSize: 22, fontWeight: 700, lineHeight: 1, color: s?.quarantined ? "var(--warning)" : "var(--text)" }}>{s?.quarantined ?? "—"}</div>
          <div className="label">{vi.quarantined}</div>
        </div>
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
        <button role="switch" aria-checked={s?.fleetOn ?? false} aria-label={vi.fleetToggle} disabled={!s} title={s ? s.engineNote ?? vi.lights[s.light] : undefined}
          onClick={() => s && onToggleFleet(!s.fleetOn)}
          style={{ width: 56, height: 28, borderRadius: 999, border: "1px solid var(--border-strong)", padding: 2,
            background: switchColor(s), display: "flex",
            justifyContent: s?.fleetOn ? "flex-end" : "flex-start" }}>
          <span style={{ width: 22, height: 22, borderRadius: "50%", background: "#F1F5F9", boxShadow: "inset 0 -2px 3px rgba(0,0,0,.25)" }} />
        </button>
        <button className="btn primary" style={{ flex: 1, display: "inline-flex", gap: 6, alignItems: "center", justifyContent: "center" }}
          onClick={onRestore}><Maximize2 size={13} />{vi.restoreFull}</button>
      </div>
    </section>
  );
}
