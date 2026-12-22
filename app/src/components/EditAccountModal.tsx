import { useEffect, useState } from "react";
import type { EditorState } from "../store/fleet";
import type { PoolEntry } from "../api/types";
import { vi } from "../i18n/vi";
import { FlagCode } from "./Flag";

const REGIONS = ["US", "UK", "CA", "SG", "KR", "JP"];
const sign = { add: "+", remove: "−", keep: " " } as const;
const color = { add: "var(--healthy)", remove: "var(--danger)", keep: "var(--text-3)" } as const;

interface Props {
  editor: EditorState;
  loadPool(): Promise<PoolEntry[]>;
  onPreview(f: { proxyUrl?: string; region?: string; poolName?: string; resolvedIp?: string; confirmLocked?: boolean }): void;
  onBack(): void;
  onApply(): void;
  onUndo(): void;
  onClose(): void;
}

export function EditAccountModal({ editor, loadPool, onPreview, onBack, onApply, onUndo, onClose }: Props) {
  const a = editor.account;
  const [proxyUrl, setProxyUrl] = useState("");
  const [region, setRegion] = useState(a.region);
  const [poolName, setPoolName] = useState("");
  const [resolvedIp, setResolvedIp] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [pool, setPool] = useState<PoolEntry[]>([]);

  useEffect(() => {
    void loadPool().then(setPool).catch(() => setPool([]));
  }, [loadPool]);

  const pick = (name: string) => {
    setPoolName(name);
    const e = pool.find((p) => p.name === name);
    if (e?.region) setRegion(e.region);
  };
  const changed = proxyUrl.trim() !== "" || poolName !== "" || resolvedIp.trim() !== "" || region !== a.region;
  const needsConfirm = a.locked && !confirm;
  const canPreview = changed && !needsConfirm;
  const p = editor.preview;
  const input = { background: "var(--sub-row-bg)", border: "1px solid var(--border-strong)", borderRadius: 6,
    color: "var(--text)", padding: "6px 8px", fontSize: 12, width: "100%", boxSizing: "border-box" as const };

  return (
    <div role="dialog" aria-modal="true" aria-label={vi.editTitle}
      style={{ position: "absolute", inset: 0, background: "rgba(10,13,18,.82)", display: "grid", placeItems: "center", zIndex: 15, padding: 8 }}>
      <div className="card" style={{ width: "min(560px, 100%)", maxHeight: "100%", overflowY: "auto", padding: 16, background: "var(--window-bg)" }}>
        <div className="label">{vi.editTitle}</div>
        <div className="mono" style={{ fontSize: 13, fontWeight: 600, margin: "4px 0 10px", display: "flex", gap: 8, alignItems: "center" }}>
          {a.id} <FlagCode code={a.region} /> <span style={{ color: "var(--text-3)" }}>{a.endpoint}</span>
        </div>

        {editor.stage === "form" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {a.locked && (
              <div role="alert" style={{ border: "1px solid var(--warning)", borderRadius: 8, padding: 10, fontSize: 12, color: "var(--warning)" }}>
                {vi.lockedWarning}
                <label style={{ display: "flex", gap: 8, marginTop: 8, color: "var(--text)" }}>
                  <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />
                  {vi.lockedConfirm}
                </label>
              </div>
            )}
            <label style={{ fontSize: 12 }}>
              {vi.fieldProxy}
              <input aria-label={vi.fieldProxy} style={input} value={poolName ? pool.find((x) => x.name === poolName)?.display ?? "" : proxyUrl}
                disabled={poolName !== ""} autoComplete="off" spellCheck={false}
                placeholder={`socks5://user:pass@host:port  (${vi.current}: ${a.endpoint})`}
                onChange={(e) => setProxyUrl(e.target.value)} />
            </label>
            <label style={{ fontSize: 12 }}>
              {vi.fieldResolvedIp}
              <input aria-label={vi.fieldResolvedIp} className="mono" style={input} value={resolvedIp} autoComplete="off" spellCheck={false}
                placeholder="198.51.100.7"
                onChange={(e) => setResolvedIp(e.target.value)} />
              <span style={{ fontSize: 10, color: "var(--text-3)" }}>{vi.resolvedIpHint}</span>
            </label>
            <label style={{ fontSize: 12 }}>
              {vi.fieldPool}
              <select aria-label={vi.fieldPool} style={input} value={poolName} onChange={(e) => pick(e.target.value)}>
                <option value="">—</option>
                {pool.map((x) => <option key={x.name} value={x.name}>{x.name} · {x.display}{x.region ? ` · ${x.region}` : ""}</option>)}
              </select>
            </label>
            <label style={{ fontSize: 12 }}>
              {vi.fieldRegion}
              <select aria-label={vi.fieldRegion} style={input} value={region} onChange={(e) => setRegion(e.target.value)}>
                {REGIONS.map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
            </label>
            {editor.error && <div role="alert" className="mono" style={{ fontSize: 11, color: "var(--danger)" }}>{editor.error}</div>}
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button className="btn" onClick={onClose}>{vi.cancel}</button>
              <button className="btn primary" disabled={!canPreview} style={{ opacity: canPreview ? 1 : 0.4 }}
                onClick={() => onPreview({
                  ...(poolName ? { poolName } : proxyUrl.trim() ? { proxyUrl: proxyUrl.trim() } : {}),
                  ...(region !== a.region ? { region } : {}),
                  ...(resolvedIp.trim() ? { resolvedIp: resolvedIp.trim() } : {}),
                  ...(a.locked ? { confirmLocked: confirm } : {}),
                })}>{vi.previewDiff}</button>
            </div>
          </div>
        )}

        {editor.stage !== "form" && p && (
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <pre className="mono" style={{ margin: 0, padding: 10, borderRadius: 8, background: "var(--sub-row-bg)", fontSize: 11, lineHeight: 1.6, maxHeight: 160, overflow: "auto", whiteSpace: "pre-wrap" }}>
              {p.diff.map((l, i) => <div key={i} data-op={l.op} style={{ color: color[l.op] }}>{sign[l.op]} {l.rule}</div>)}
            </pre>
            {p.newLane && <div className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>{vi.newLane}: {p.newLane}</div>}
            <div className="mono" style={{ fontSize: 11 }}>
              {p.verdict.kind === "match" && <span style={{ color: "var(--healthy)" }}>{vi.geoMatchLong}{p.detected ? ` (${p.detected})` : ""}</span>}
              {p.verdict.kind === "mismatch" && <span style={{ color: "var(--warning)" }}>{p.verdict.label}</span>}
              {p.verdict.kind === "unknown" && <span style={{ color: "var(--text-3)" }}>{vi.geoUnknown}</span>}
            </div>
            {p.blocking.length > 0 && (
              <div role="alert" style={{ fontSize: 12, color: "var(--danger)" }}>
                <div className="label">{vi.issues}</div>
                {p.blocking.map((b) => <div key={b} className="mono">{b}</div>)}
              </div>
            )}
            {p.warnings.map((w) => <div key={w} className="mono" style={{ fontSize: 11, color: "var(--warning)" }}>{w}</div>)}
            {editor.error && <div role="alert" className="mono" style={{ fontSize: 11, color: "var(--danger)" }}>{editor.error}</div>}
            {editor.stage === "applied" && <div style={{ fontSize: 12, color: "var(--healthy)" }}>{vi.editApplied}</div>}
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              {editor.stage === "preview" ? (
                <>
                  <button className="btn" onClick={onBack}>{vi.back}</button>
                  <button className="btn primary" disabled={!p.ok} style={{ opacity: p.ok ? 1 : 0.4 }} onClick={onApply}>{vi.apply}</button>
                </>
              ) : (
                <>
                  <button className="btn" style={{ borderColor: "var(--warning)", color: "var(--warning)" }} onClick={onUndo}>{vi.rollback}</button>
                  <button className="btn primary" onClick={onClose}>{vi.closeDialog}</button>
                </>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
