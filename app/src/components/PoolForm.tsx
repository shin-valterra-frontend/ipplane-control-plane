import { useEffect, useState } from "react";
import type { FleetApi, PoolOptions, PoolPreview, PoolRequest } from "../api/types";
import { vi } from "../i18n/vi";

const inputStyle = { background: "var(--elevated-pill)", color: "var(--text)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "4px 8px", fontSize: 12 } as const;

/** Add a pool (Country ▸ Subdivision ▸ City ▸ ASN ▸ CIDRs ▸ proxies) or merge a preset. Always previews first. */
export function PoolForm({ api, onDone }: { api: FleetApi; onDone(): void }) {
  const [opts, setOpts] = useState<PoolOptions | null>(null);
  const [poolId, setPoolId] = useState("");
  const [country, setCountry] = useState("");
  const [sub, setSub] = useState("");
  const [city, setCity] = useState("");
  const [asn, setAsn] = useState("");
  const [cidrs, setCidrs] = useState("");
  const [proxies, setProxies] = useState("");
  const [preset, setPreset] = useState("");
  const [req, setReq] = useState<PoolRequest | null>(null);
  const [prev, setPrev] = useState<PoolPreview | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => { void api.poolOptions().then(setOpts); }, [api]);
  if (!opts) return null;
  const subs = opts.subdivisions[country];

  const build = (): PoolRequest => ({
    poolId: poolId.trim(), country,
    subdivision: sub.trim() || undefined, city: city.trim() || undefined,
    asn: asn.trim() ? Number(asn) : undefined,
    cidrs: cidrs.split(/[\s,]+/).filter(Boolean),
    proxies: proxies.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
      const [proxy = "", resolvedIp] = l.split(/\s+/);
      return { proxy, resolvedIp };
    }),
  });
  const preview = async (r: PoolRequest) => {
    setMsg(null);
    try { setReq(r); setPrev(await api.poolPreview(r)); } catch (e) { setPrev(null); setMsg(String(e)); }
  };
  const write = async () => {
    if (!req) return;
    try {
      const r = await api.poolApply(req);
      setMsg(`${vi.poolWritten} ${r.backup}`);
      setPrev(null);
      onDone();
    } catch (e) { setMsg(String(e)); }
  };

  return (
    <div style={{ border: "1px solid var(--border)", borderRadius: 8, padding: 10, marginTop: 8, display: "grid", gap: 6 }}>
      <div className="label">{vi.poolAdd}</div>
      <input aria-label="pool_id" placeholder="pool_id (vd us-ca-losangeles-att)" value={poolId} onChange={(e) => setPoolId(e.target.value)} className="mono" style={inputStyle} />
      <div style={{ display: "flex", gap: 6 }}>
        <select aria-label="Quốc gia" value={country} onChange={(e) => { setCountry(e.target.value); setSub(""); }} style={{ ...inputStyle, flex: 1 }}>
          <option value="">Quốc gia…</option>
          {opts.countries.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
        {subs ? (
          <select aria-label="Bang/tỉnh" value={sub} onChange={(e) => setSub(e.target.value)} style={{ ...inputStyle, flex: 1 }}>
            <option value="">Bang/tỉnh (tuỳ chọn)</option>
            {subs.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        ) : (
          <input aria-label="Bang/tỉnh" placeholder={country ? `${country}-XX (chưa có bảng offline)` : "Bang/tỉnh"} value={sub} onChange={(e) => setSub(e.target.value)} className="mono" style={{ ...inputStyle, flex: 1 }} />
        )}
        <input aria-label="Thành phố" placeholder="Thành phố" value={city} onChange={(e) => setCity(e.target.value)} style={{ ...inputStyle, flex: 1 }} />
        <input aria-label="ASN" placeholder="ASN" value={asn} onChange={(e) => setAsn(e.target.value.replace(/\D/g, ""))} className="mono" style={{ ...inputStyle, width: 70 }} />
      </div>
      <input aria-label="CIDR" placeholder="CIDR (tuỳ chọn, cách nhau bằng dấu phẩy)" value={cidrs} onChange={(e) => setCidrs(e.target.value)} className="mono" style={inputStyle} />
      <textarea aria-label="Danh sách proxy" rows={3} placeholder={"Mỗi dòng một proxy: URL [resolved_ip]\\nhttp://107.225.73.142:8080"} value={proxies} onChange={(e) => setProxies(e.target.value)} className="mono" style={inputStyle} />
      <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
        <button className="btn" onClick={() => void preview(build())}>{vi.poolPreview}</button>
        <span style={{ flex: 1 }} />
        <select aria-label="Preset" value={preset} onChange={(e) => setPreset(e.target.value)} style={inputStyle}>
          <option value="">Preset quốc gia…</option>
          {opts.presets.map((p) => <option key={p} value={p}>{p}</option>)}
        </select>
        <button className="btn" disabled={!preset} onClick={() => void preview({ preset })}>{vi.presetPreview}</button>
      </div>
      {prev && (
        <div role="region" aria-label={vi.poolPreviewTitle} style={{ fontSize: 11 }}>
          <div className="mono" style={{ color: "var(--text-2)" }}>{prev.file}</div>
          {prev.added.map((a) => <div key={a} className="mono" style={{ color: "var(--healthy)" }}>+ {a}</div>)}
          {prev.kept.map((a) => <div key={a} className="mono" style={{ color: "var(--text-2)" }}>= {a} ({vi.poolKept})</div>)}
          {prev.issues.map((i, n) => (
            <div key={n} style={{ color: i.severity === "block" ? "var(--danger)" : "var(--warning)" }}>
              {i.severity === "block" ? "CHẶN" : "CẢNH BÁO"} {i.poolId}: {i.message}
            </div>
          ))}
          <div className="mono">{vi.poolAfter}: {prev.totalAfter}</div>
          <button className="btn primary" disabled={prev.blocked || prev.added.length === 0} onClick={() => void write()} style={{ marginTop: 6 }}>{vi.poolWrite}</button>
        </div>
      )}
      {msg && <div role="status" style={{ fontSize: 11, color: "var(--text-2)" }}>{msg}</div>}
    </div>
  );
}
