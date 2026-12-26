import { HelpCircle, Minus, PictureInPicture2, Shield, X } from "lucide-react";
import type { FleetSnapshot } from "../api/types";
import { vi } from "../i18n/vi";

interface Props {
  snapshot: FleetSnapshot | null;
  onCompact(): void;
  onMinimize(): void;
  onClose(): void;
  onHelp(): void;
}

export function TopCapsule({ snapshot, onCompact, onMinimize, onClose, onHelp }: Props) {
  const b = snapshot?.badges;
  return (
    <div data-tauri-drag-region style={{ height: 48, display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
      {/* the title block never shrinks, so nothing can be drawn over "IppLane" */}
      <div data-tauri-drag-region style={{ display: "flex", alignItems: "center", gap: 8, flex: "0 0 auto" }}>
        <div data-tauri-drag-region style={{ width: 24, height: 24, borderRadius: 6, background: "var(--cyan)", display: "grid", placeItems: "center" }}>
          <Shield size={14} color="#04121c" />
        </div>
        <div data-tauri-drag-region style={{ lineHeight: 1.2, whiteSpace: "nowrap" }}>
          <div data-tauri-drag-region style={{ fontSize: 14, fontWeight: 600 }}>IppLane</div>
          <div data-tauri-drag-region className="label" style={{ letterSpacing: ".03em", fontSize: 9 }}>{vi.appSub}</div>
        </div>
      </div>
      <div data-tauri-drag-region style={{ flex: "1 1 0", minWidth: 2, alignSelf: "stretch" }} />
      <div data-tauri-drag-region style={{ display: "flex", alignItems: "center", gap: 5, flex: "0 0 auto" }}>
        <span data-tauri-drag-region className="pill mono">{b?.f4Island ? "F4 · UK ISLAND" : "F4 · —"}</span>
        <span className="pill mono">
          <span className="dot" style={{ background: b?.wfpActive ? "var(--healthy)" : "var(--danger)" }} />
          {b?.backend ?? "WFP"} {b?.wfpActive ? "ACTIVE" : "OFF"}
        </span>
        {/* the prefix lives in the tooltip (click copies it), not under the pill */}
        <button className="pill mono" aria-label={`TAILSCALE v6 ${b?.tailscalePrefix ?? ""}`}
          title={`${b?.tailscalePrefix ?? ""} (bấm để sao chép)`}
          onClick={() => void navigator.clipboard?.writeText(b?.tailscalePrefix ?? "")}
          style={{ cursor: "copy" }}>
          <span className="dot" style={{ background: "var(--tailscale)" }} />
          TAILSCALE v6
        </button>
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 0, flex: "0 0 auto" }}>
        <button className="icon-btn" style={{ width: 24 }} aria-label={vi.help} onClick={onHelp}><HelpCircle size={14} /></button>
        <button className="icon-btn" aria-label={vi.compact14} title={vi.compact14} onClick={onCompact}
          style={{ width: "auto", padding: "0 5px", gap: 2 }}>
          <PictureInPicture2 size={13} /><span className="mono" style={{ fontSize: 10 }}>14%</span>
        </button>
        <button className="icon-btn" style={{ width: 24 }} aria-label={vi.minimizeTaskbar} onClick={onMinimize}><Minus size={14} /></button>
        <button className="icon-btn" style={{ width: 24 }} aria-label={vi.close} onClick={onClose}><X size={14} /></button>
      </div>
    </div>
  );
}
