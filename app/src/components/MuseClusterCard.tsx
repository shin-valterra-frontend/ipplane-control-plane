import { useState } from "react";
import { ChevronDown, ChevronRight, Sparkles } from "lucide-react";
import type { AccountDetail, FleetSnapshot, GeoDbStatus } from "../api/types";
import { vi } from "../i18n/vi";
import { AccountList } from "./AccountList";
import { countColor } from "./light";

interface Props {
  s: FleetSnapshot["muse"];
  accounts: AccountDetail[];
  geoDb: GeoDbStatus;
  onProbe(id: string): Promise<void> | void;
  onEdit(a: AccountDetail): void;
  onGeoHelp(): void;
}

export function MuseClusterCard({ s, accounts, geoDb, onProbe, onEdit, onGeoHelp }: Props) {
  const [open, setOpen] = useState(false);
  const pct = s.total ? (s.healthy / s.total) * 100 : 0;
  return (
    <section>
      <div className="label" style={{ marginBottom: 6 }}>{vi.museLabel}</div>
      <div className="card" style={{ position: "relative", padding: "12px 14px 12px 17px",
        display: "flex", alignItems: "center", gap: 12, overflow: "hidden" }}>
        <span style={{ position: "absolute", left: 0, top: 0, bottom: 0, width: 3, background: "var(--cyan)" }} />
        <button className="icon-btn" aria-expanded={open} aria-label={`${vi.viewAccounts} Muse`}
          onClick={() => setOpen(!open)}>
          {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
        </button>
        <Sparkles size={18} color="var(--cyan)" />
        <span style={{ fontSize: 12, fontWeight: 600, flex: "1 1 150px", minWidth: 150, lineHeight: 1.25 }}>{vi.museTitle}</span>
        <div style={{ width: 100, height: 6, borderRadius: 3, background: "var(--elevated-pill)", flex: "0 0 auto" }}>
          <div style={{ width: `${pct}%`, height: "100%", borderRadius: 3, background: "var(--healthy)" }} />
        </div>
        <span className="mono" style={{ fontSize: 11, color: countColor(s.healthy) }}>
          {vi.healthy} · {s.healthy}/{s.total}
        </span>
        <select aria-label={vi.batch} defaultValue={s.batch} className="mono pill" style={{ color: "var(--text)" }}>
          {s.batches.map((b) => <option key={b}>{b}</option>)}
        </select>
      </div>
      {open && <AccountList label="Muse" accounts={accounts} geoDb={geoDb} onProbe={onProbe} onEdit={onEdit} onGeoHelp={onGeoHelp} />}
    </section>
  );
}
