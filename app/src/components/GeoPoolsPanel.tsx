import { useEffect, useState } from "react";
import type { FleetApi, PoolsView } from "../api/types";
import { vi } from "../i18n/vi";
import { PoolForm } from "./PoolForm";

/** Geo hierarchy (country > subdivision > city), GeoIP database banner, and BLOCK vs WARN findings. */
export function GeoPoolsPanel({ api }: { api: FleetApi }) {
  const [v, setV] = useState<PoolsView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [form, setForm] = useState(false);
  const reload = () => { api.getPools().then(setV).catch((e) => setErr(String(e))); };
  useEffect(reload, [api]);
  if (err) return <div role="alert" style={{ fontSize: 12, color: "var(--danger)" }}>{err}</div>;
  if (!v) return null;
  const blocks = v.issues.filter((i) => i.severity === "block");
  const warns = v.issues.filter((i) => i.severity === "warn");
  return (
    <section aria-label={vi.geoPools} style={{ margin: "10px 0 4px" }}>
      <div style={{ fontSize: 13, fontWeight: 600 }}>{vi.geoPools}</div>
      <div className="mono" style={{ fontSize: 11, color: v.banner.startsWith("loaded") ? "var(--healthy)" : "var(--warning)", margin: "4px 0" }}>
        GeoIP DB: {v.banner}
      </div>
      {v.pools === 0 ? (
        <div style={{ fontSize: 12, color: "var(--text-2)" }}>{vi.geoPoolsNone}</div>
      ) : (
        <ul className="mono" aria-label={vi.geoTree} style={{ listStyle: "none", margin: 0, padding: 0, fontSize: 11 }}>
          {v.tree.map((c) => (
            <li key={c.country}>
              {c.country}
              <ul style={{ listStyle: "none", paddingLeft: 14, margin: 0 }}>
                {c.subdivisions.map((s) => (
                  <li key={s.subdivision}>
                    {s.subdivision}
                    <ul style={{ listStyle: "none", paddingLeft: 14, margin: 0 }}>
                      {s.cities.map((x) => (
                        <li key={x.city} style={{ color: "var(--text-2)" }}>{x.city} · {x.pools} pool · {x.proxies} proxy</li>
                      ))}
                    </ul>
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      )}
      <button className="btn" style={{ marginTop: 6 }} onClick={() => setForm((x) => !x)}>{vi.poolOpenForm}</button>
      {form && <PoolForm api={api} onDone={reload} />}
      {blocks.length > 0 && (
        <div role="alert" style={{ marginTop: 6 }}>
          <div className="label" style={{ color: "var(--danger)" }}>{vi.poolBlocks} ({blocks.length})</div>
          {blocks.map((i, n) => <div key={n} style={{ fontSize: 11, color: "var(--danger)" }}>{i.poolId}: {i.message}</div>)}
        </div>
      )}
      {warns.length > 0 && (
        <div style={{ marginTop: 6 }}>
          <div className="label" style={{ color: "var(--warning)" }}>{vi.poolWarns} ({warns.length})</div>
          {warns.map((i, n) => <div key={n} style={{ fontSize: 11, color: "var(--text-2)" }}>{i.poolId}: {i.message}</div>)}
        </div>
      )}
    </section>
  );
}
