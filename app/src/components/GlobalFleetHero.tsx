import type { FleetSnapshot } from "../api/types";
import { vi } from "../i18n/vi";
import { countColor, LIGHT_COLOR, switchColor } from "./light";

function Ring({ pct }: { pct: number }) {
  const r = 11.5, c = 2 * Math.PI * r;
  return (
    <svg width="28" height="28" viewBox="0 0 28 28" aria-hidden>
      <circle cx="14" cy="14" r={r} fill="none" stroke="rgba(148,163,184,.16)" strokeWidth="3" />
      <circle cx="14" cy="14" r={r} fill="none" stroke="var(--healthy)" strokeWidth="3"
        strokeDasharray={`${(pct / 100) * c} ${c}`} transform="rotate(-90 14 14)" />
    </svg>
  );
}

export function GlobalFleetHero({ s, onToggle, starting }: { s: FleetSnapshot; onToggle(on: boolean): void; starting?: string | null }) {
  const metric = (label: string, val: string, color?: string, testId?: string) => (
    <div>
      <div className="label">{label}</div>
      <div data-testid={testId} className="mono" style={{ fontSize: 14, color }}>{val}</div>
    </div>
  );
  return (
    <section className="card" style={{ borderRadius: 14, padding: "16px 18px",
      borderColor: "rgba(34,211,238,.22)",
      background: "radial-gradient(circle at 82% 50%, rgba(14,165,233,.18), transparent 60%), var(--card-bg)" }}>
      <div className="label">{vi.fleetLanes}</div>
      <div style={{ display: "flex", alignItems: "center", gap: 12, margin: "10px 0 14px" }}>
        <Ring pct={s.activeSessions ? (100 * s.online) / s.activeSessions : 0} />
        <span className="mono" style={{ fontSize: 28, fontWeight: 700 }}>{s.activeSessions}</span>
        <span style={{ fontSize: 14, color: "var(--text-2)", flex: 1 }}>{vi.activeSessions}</span>
        <button role="switch" aria-checked={s.fleetOn} aria-label={vi.fleetToggle}
          onClick={() => onToggle(!s.fleetOn)} aria-busy={!!starting}
          style={{ width: 76, height: 38, borderRadius: 999, border: "1px solid var(--border-strong)", padding: 3,
            background: switchColor(s),
            display: "flex", justifyContent: s.fleetOn ? "flex-end" : "flex-start" }}>
          <span style={{ width: 30, height: 30, borderRadius: "50%", background: "#F1F5F9",
            boxShadow: "inset 0 -2px 3px rgba(0,0,0,.25)" }} />
        </button>
      </div>
      <div data-testid="light" data-light={s.light} className="mono" style={{ fontSize: 11, marginBottom: 8, color: "var(--text-2)" }}>
        <span className="dot" style={{ background: LIGHT_COLOR[s.light], display: "inline-block", marginRight: 6 }} />
        {s.engineNote ?? vi.lights[s.light]}
      </div>
      {starting && <div role="status" data-testid="starting" className="mono" style={{ fontSize: 11, color: "var(--accent, var(--text-2))", marginBottom: 8 }}>{starting}</div>}
      <div style={{ display: "flex", gap: 28 }}>
        {metric(vi.online, String(s.online), countColor(s.online))}
        {metric(vi.quarantined, String(s.quarantined), s.quarantined ? "var(--warning)" : undefined)}
        {metric(vi.ping, s.pingMs === null ? vi.unknown : `${s.pingMs}ms`, undefined, "ping")}
        {metric(vi.rules, `${s.rulesApplied}/${s.rulesTotal} ✓`)}
      </div>
    </section>
  );
}
