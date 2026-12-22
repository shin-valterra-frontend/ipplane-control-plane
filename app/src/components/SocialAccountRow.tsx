import { RotateCcw } from "lucide-react";
import type { SocialNetwork } from "../api/types";
import { vi } from "../i18n/vi";

export function SocialAccountRow({ n, onRetry }: { n: SocialNetwork; onRetry(): void }) {
  const warn = n.quarantined > 0;
  const color = warn ? "var(--warning)" : "var(--healthy)";
  return (
    <div style={{ height: 44, borderRadius: 8, background: "var(--sub-row-bg)",
      border: "1px solid var(--border-sub)", display: "flex", alignItems: "center", gap: 10, padding: "0 12px" }}>
      <span className="mono" style={{ width: 28, height: 22, borderRadius: 6, display: "grid", placeItems: "center",
        fontSize: 11, background: "var(--elevated-pill)" }}>{n.code}</span>
      <span style={{ fontSize: 12, flex: 1 }}>{n.name}</span>
      {warn && <span className="mono" style={{ fontSize: 11, color }}>{n.quarantined} {vi.quarantined}</span>}
      <span className="mono" style={{ fontSize: 11, color }}>
        {n.healthy}/{n.accounts}
      </span>
      {warn && (
        <button className="icon-btn" aria-label={`${vi.retry} ${n.name}`} onClick={onRetry}>
          <RotateCcw size={13} />
        </button>
      )}
    </div>
  );
}
