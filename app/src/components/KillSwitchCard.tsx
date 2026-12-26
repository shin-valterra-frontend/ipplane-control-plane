import { Lock } from "lucide-react";
import type { FleetSnapshot } from "../api/types";
import { vi } from "../i18n/vi";

interface Props {
  k: FleetSnapshot["killSwitch"];
  leakGuard?: FleetSnapshot["leakGuard"];
  healthPct: number;
  tailscalePrefix?: string;
  onCleanup(): void;
  onDiags(): void;
}

export function KillSwitchCard({ k, leakGuard, healthPct, tailscalePrefix, onCleanup, onDiags }: Props) {
  return (
    <section>
      <div className="label" style={{ marginBottom: 6 }}>{vi.wfpLabel}</div>
      <div className="card" style={{ overflow: "hidden" }}>
        <div style={{ padding: "12px 14px", display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <Lock size={18} color="var(--danger)" />
            <span style={{ fontSize: 12, fontWeight: 600, flex: 1 }}>
              {vi.killSwitch}: {k.armed ? vi.armed : vi.notArmed} · {vi.perLane}
            </span>
            <span className="pill" title={k.hardPermit ? undefined : vi.softPermitTip}>{k.hardPermit ? vi.hardPermit : vi.softPermit}</span>
          </div>
          <div className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>
            {vi.mediaTunnel}: UDP {k.mediaUdp} | TCP {k.mediaTcp} · {vi.ipv6Bypass}: {k.ipv6Bypass ? vi.active : "—"}
          </div>
          {leakGuard && (
            <div className="mono" style={{ fontSize: 11, color: leakGuard.programs > 0 ? "var(--text-2)" : "var(--warning)" }}>
              {vi.leakGuard(leakGuard.programs, leakGuard.reason)}
            </div>
          )}
          {tailscalePrefix && (
            <div className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>Tailscale v6: {tailscalePrefix}</div>
          )}
        </div>
        <div style={{ height: 28, borderTop: "1px solid var(--border-sub)", background: "var(--sub-row-bg)",
          display: "flex", alignItems: "center", justifyContent: "space-between", padding: "0 14px" }}>
          <span className="label mono" style={{ color: "var(--text-2)" }}>{vi.systemHealth}: {healthPct}%</span>
          <button className="label" onClick={onCleanup}
            style={{ background: "none", border: 0, color: "var(--warning)" }}>{vi.wfpCleanup}</button>
          <button className="label" onClick={onDiags}
            style={{ background: "none", border: 0, color: "var(--text-2)" }}>{vi.diags}</button>
        </div>
      </div>
    </section>
  );
}
