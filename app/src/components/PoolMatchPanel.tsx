import { useState } from "react";
import type { FleetApi, MatchPreview } from "../api/types";
import { vi } from "../i18n/vi";

const tone = { assign: "var(--healthy)", keep: "var(--text-2)", skip: "var(--text-3)", none: "var(--warning)", confirm: "var(--warning)" } as const;
const sign = { assign: "+", keep: "=", skip: "-", none: "!", confirm: "?" } as const;

/** "Kiểm tra pool": probe the proxy manifest, preview the match, then write it (backup, undoable). */
export function PoolMatchPanel({ api }: { api: FleetApi }) {
  const [p, setP] = useState<MatchPreview | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const run = async (f: () => Promise<void>) => {
    try { await f(); } catch (e) { setMsg(String(e)); }
  };
  const writable = p?.lines.some((l) => l.action === "assign") ?? false;
  return (
    <section aria-label={vi.matchTitle} style={{ margin: "10px 0 4px" }}>
      <div style={{ fontSize: 13, fontWeight: 600 }}>{vi.matchTitle}</div>
      <div style={{ fontSize: 11, color: "var(--text-2)" }}>{vi.matchHint}</div>
      <div style={{ display: "flex", gap: 6, marginTop: 6, flexWrap: "wrap" }}>
        <button className="btn" onClick={() => void run(async () => { setMsg(null); setP(await api.poolMatchPreview()); })}>{vi.matchCheck}</button>
        {writable && (
          <button className="btn primary" onClick={() => void run(async () => {
            const r = await api.poolMatchApply(false);
            setMsg(`Đã ghi ${r.changed.length} tài khoản. Backup: ${r.backup}`);
            setP(null);
          })}>{vi.matchApply}</button>
        )}
        <button className="btn" onClick={() => void run(async () => { await api.poolMatchRollback(); setMsg("Đã khôi phục bản .bak gần nhất."); setP(null); })}>{vi.matchRollback}</button>
      </div>
      {p && (
        <div style={{ marginTop: 6, fontSize: 11 }}>
          <div className="mono" style={{ color: "var(--text-2)" }}>{p.alive}/{p.proxies} proxy còn sống · {p.file}</div>
          {p.lines.length === 0 && <div>{vi.matchNothing}</div>}
          {p.lines.map((l) => (
            <div key={l.account} className="mono" style={{ color: tone[l.action] }}>{sign[l.action]} {l.account} ({l.region}) {l.detail}</div>
          ))}
        </div>
      )}
      {msg && <div role="status" style={{ marginTop: 6, fontSize: 11, color: "var(--text-2)" }}>{msg}</div>}
    </section>
  );
}
