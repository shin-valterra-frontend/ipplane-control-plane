import { HelpCircle, Minus, X, Maximize2, Shield } from "lucide-react";
import type { FleetSnapshot } from "../api/types";
import { vi } from "../i18n/vi";

interface Props {
  snapshot: FleetSnapshot | null;
  mini: boolean;
  onMini(v: boolean): void;
  onClose(): void;
  onHelp(): void;
}

export function TopCapsule({ snapshot, mini, onMini, onClose, onHelp }: Props) {
  const b = snapshot?.badges;
  if (mini) {
    return (
      <div data-tauri-drag-region style={{ height: 56, display: "flex", alignItems: "center",
        gap: 8, padding: "0 12px" }}>
        <Shield size={20} color="var(--cyan)" />
        <span className="mono" style={{ fontSize: 12, flex: 1 }}>
          {snapshot ? `${snapshot.activeSessions} · ${snapshot.pingMs}ms` : "…"}
        </span>
        <span className="dot" style={{ background: b?.wfpActive ? "var(--healthy)" : "var(--danger)" }} />
        <button className="icon-btn" aria-label={vi.expand} onClick={() => onMini(false)}>
          <Maximize2 size={14} />
        </button>
      </div>
    );
  }
  return (
    <div data-tauri-drag-region style={{ height: 48, display: "flex", alignItems: "center", gap: 10 }}>
      <div style={{ width: 24, height: 24, borderRadius: 6, background: "var(--cyan)", display: "grid", placeItems: "center" }}>
        <Shield size={14} color="#04121c" />
      </div>
      <div style={{ lineHeight: 1.2 }}>
        <div style={{ fontSize: 14, fontWeight: 600 }}>IppLane</div>
        <div className="label">{vi.appSub}</div>
      </div>
      <div style={{ flex: 1 }} />
      <span className="pill mono">{b?.f4Island ? "F4 · UK ISLAND" : "F4 · —"}</span>
      <span className="pill mono">
        <span className="dot" style={{ background: b?.wfpActive ? "var(--healthy)" : "var(--danger)" }} />
        {b?.backend ?? "WFP"} ACTIVE
      </span>
      <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end" }}>
        <span className="pill mono">
          <span className="dot" style={{ background: "var(--tailscale)" }} />
          TAILSCALE v6
        </span>
        <span className="mono" style={{ fontSize: 9, color: "var(--text-3)" }}>{b?.tailscalePrefix}</span>
      </div>
      <button className="icon-btn" aria-label={vi.help} onClick={onHelp}><HelpCircle size={14} /></button>
      <button className="icon-btn" aria-label={vi.minimize} onClick={() => onMini(true)}><Minus size={14} /></button>
      <button className="icon-btn" aria-label={vi.close} onClick={onClose}><X size={14} /></button>
    </div>
  );
}
