import { Lock } from "lucide-react";
import type { AccountDetail } from "../api/types";
import { vi } from "../i18n/vi";

const stateColor = (s: string) =>
  s === "Active" ? "var(--healthy)" : s === "Stopped" ? "var(--text-3)" : "var(--warning)";

export function AccountList({ label, accounts }: { label: string; accounts: AccountDetail[] }) {
  return (
    <ul aria-label={`${vi.accountsOf} ${label}`}
      style={{ listStyle: "none", margin: "4px 0 0", padding: 0, maxHeight: 176, overflowY: "auto",
        display: "flex", flexDirection: "column", gap: 2 }}>
      {accounts.map((a) => (
        <li key={a.id} className="mono" style={{ display: "flex", alignItems: "center", gap: 8,
          fontSize: 11, padding: "3px 12px", borderRadius: 6, background: "var(--card-bg)" }}>
          <span style={{ flex: "0 0 110px" }}>{a.id}</span>
          <span style={{ flex: "0 0 34px", color: "var(--cyan)" }}>[{a.region}]</span>
          <span style={{ flex: 1, color: "var(--text-2)" }}>{a.endpoint}</span>
          {a.locked && <Lock size={11} color="var(--text-3)" aria-label={vi.locked} />}
          {a.blocked && <span style={{ color: "var(--warning)" }}>{vi.laneBlocked}</span>}
          <span style={{ color: stateColor(a.state), flex: "0 0 96px", textAlign: "right" }}>
            {vi.states[a.state] ?? a.state}
          </span>
        </li>
      ))}
    </ul>
  );
}
