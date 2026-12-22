import { useState } from "react";
import { ChevronDown, ChevronUp } from "lucide-react";
import type { AccountDetail, FleetSnapshot, GeoDbStatus, SocialId } from "../api/types";
import { vi } from "../i18n/vi";
import { DotMatrix } from "./DotMatrix";
import { SocialAccountRow } from "./SocialAccountRow";
import { SparklinePair } from "./SparklinePair";

interface Props {
  s: FleetSnapshot["social"];
  accounts: AccountDetail[];
  geoDb: GeoDbStatus;
  onProbe(id: string): Promise<void> | void;
  onEdit(a: AccountDetail): void;
  onGeoHelp(): void;
  onSync(): void;
  onDryRun(): void;
  onRetry(n: SocialId): void;
}

export function SocialFleetSection({ s, accounts, geoDb, onProbe, onEdit, onGeoHelp, onSync, onDryRun, onRetry }: Props) {
  const [open, setOpen] = useState(true);
  const [expanded, setExpanded] = useState<string | null>(null);
  return (
    <section>
      <div className="label" style={{ marginBottom: 6 }}>{vi.socialLabel}</div>
      <div className="card" style={{ position: "relative", padding: "12px 14px 12px 17px", overflow: "hidden" }}>
        <span style={{ position: "absolute", left: 0, top: 0, bottom: 0, width: 3, background: "var(--purple)" }} />
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span style={{ fontSize: 12, fontWeight: 600, flex: 1 }}>{vi.socialTitle}</span>
          <span className="pill mono">{vi.batchPreset}: {s.preset}</span>
          <button className="icon-btn" aria-label={open ? vi.collapse : vi.expandSection}
            onClick={() => setOpen(!open)}>
            {open ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
          </button>
        </div>
        {open && (
          <>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", margin: "12px 0" }}>
              <DotMatrix dots={s.matrix} />
              <div style={{ display: "flex", flexDirection: "column", gap: 8, alignItems: "flex-end" }}>
                <div data-testid="throughput" className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>
                  {vi.throughput}: {s.throughputPerMin === null ? vi.unknown : `${s.throughputPerMin} req/m`} · {vi.concurrency}: {s.maxConcurrency} {vi.max}
                </div>
                <SparklinePair latency={s.latencyHistory} throughput={s.throughputHistory} />
                <div style={{ display: "flex", gap: 8 }}>
                  <button className="btn" onClick={onDryRun}>{vi.dryRun}</button>
                  <button className="btn primary" onClick={onSync}>{vi.syncPreset}</button>
                </div>
              </div>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {s.networks.map((n) => (
                <SocialAccountRow key={n.id} n={n}
                  accounts={accounts.filter((a) => a.group === n.id)}
                  expanded={expanded === n.id}
                  geoDb={geoDb}
                  onProbe={onProbe}
                  onEdit={onEdit}
                  onGeoHelp={onGeoHelp}
                  onToggle={() => setExpanded(expanded === n.id ? null : n.id)}
                  onRetry={() => onRetry(n.id)} />
              ))}
            </div>
          </>
        )}
      </div>
    </section>
  );
}
