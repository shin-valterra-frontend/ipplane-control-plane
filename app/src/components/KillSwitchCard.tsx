import { Lock } from "lucide-react";
import type { FleetSnapshot } from "../api/types";
import { vi } from "../i18n/vi";

interface Props {
  k: FleetSnapshot["killSwitch"];
  healthPct: number;
  onToggleBlock(on: boolean): void;
  onCleanup(): void;
  onDiags(): void;
}

export function KillSwitchCard({ k, healthPct, onToggleBlock, onCleanup, onDiags }: Props) {
  return (
    <section>
      <div className="label" style={{ marginBottom: 6 }}>{vi.wfpLabel}</div>
      <div className="card" style={{ overflow: "hidden" }}>
        <div style={{ padding: "12px 14px", display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <Lock size={18} color="var(--danger)" />
            <span style={{ fontSize: 12, fontWeight: 600, flex: 1 }}>
              {vi.killSwitch}: {k.armed ? vi.armed : "—"} / {vi.blockTraffic} (
              <button onClick={() => onToggleBlock(!k.blockAccountTraffic)} aria-pressed={k.blockAccountTraffic}
                className="mono" style={{ background: "none", border: 0, padding: 0,
                  color: k.blockAccountTraffic ? "var(--danger)" : "var(--text-2)", fontWeight: 600 }}>
                {k.blockAccountTraffic ? vi.on : vi.off}
              </button>)
            </span>
            {k.hardPermit && <span className="pill">{vi.hardPermit}</span>}
          </div>
          <div className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>
            {vi.mediaTunnel}: UDP {k.mediaUdp} | TCP {k.mediaTcp} · {vi.ipv6Bypass}: {k.ipv6Bypass ? vi.active : "—"}
          </div>
        </div>
        <div style={{ height: 28, borderTop: "1px solid var(--border-sub)", background: "var(--sub-row-bg)",
          display: "flex", alignItems: "center", justifyContent: "space-between", padding: "0 14px" }}>
          <span className="label mono">{vi.systemHealth}: {healthPct}%</span>
          <button className="label" onClick={onCleanup}
            style={{ background: "none", border: 0, color: "var(--warning)" }}>{vi.wfpCleanup}</button>
          <button className="label" onClick={onDiags}
            style={{ background: "none", border: 0 }}>{vi.diags}</button>
        </div>
      </div>
    </section>
  );
}
