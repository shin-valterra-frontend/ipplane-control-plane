import { ChevronDown, ChevronRight, RotateCcw } from "lucide-react";
import type { AccountDetail, GeoDbStatus, SocialNetwork } from "../api/types";
import { vi } from "../i18n/vi";
import { AccountList } from "./AccountList";
import { countColor } from "./light";

interface Props {
  n: SocialNetwork;
  accounts: AccountDetail[];
  expanded: boolean;
  geoDb: GeoDbStatus;
  onToggle(): void;
  onRetry(): void;
  onProbe(id: string): Promise<void> | void;
  onEdit(a: AccountDetail): void;
  onGeoHelp(): void;
}

export function SocialAccountRow({ n, accounts, expanded, geoDb, onToggle, onRetry, onProbe, onEdit, onGeoHelp }: Props) {
  const warn = n.quarantined > 0;
  const color = warn ? "var(--warning)" : countColor(n.healthy);
  return (
    <div>
      <div style={{ height: 44, borderRadius: 8, background: "var(--sub-row-bg)",
        border: "1px solid var(--border-sub)", display: "flex", alignItems: "center", gap: 10, padding: "0 12px" }}>
        <button className="icon-btn" aria-expanded={expanded}
          aria-label={`${vi.viewAccounts} ${n.name}`} onClick={onToggle}>
          {expanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
        </button>
        <span className="mono" style={{ width: 28, height: 22, borderRadius: 6, display: "grid", placeItems: "center",
          fontSize: 11, background: "var(--elevated-pill)" }}>{n.code}</span>
        <span title={n.name} style={{ fontSize: 12, flex: 1, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{n.name}</span>
        {warn && <span className="mono" style={{ fontSize: 11, color }}>{n.quarantined} {vi.quarantined}</span>}
        <span className="mono" style={{ fontSize: 11, color }}>{n.healthy}/{n.accounts}</span>
        {warn && (
          <button className="icon-btn" aria-label={`${vi.retry} ${n.name}`} onClick={onRetry}>
            <RotateCcw size={13} />
          </button>
        )}
      </div>
      {expanded && <AccountList label={n.name} accounts={accounts} geoDb={geoDb} onProbe={onProbe} onEdit={onEdit} onGeoHelp={onGeoHelp} />}
    </div>
  );
}
