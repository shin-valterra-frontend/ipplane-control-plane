import { useState } from "react";
import { ArrowRight, Check, Info, Lock, Pencil, ScanSearch } from "lucide-react";
import type { AccountDetail, GeoDbStatus } from "../api/types";
import { vi } from "../i18n/vi";
import { FlagCode } from "./Flag";

/** "Active" is only the engine's plan; green needs a passed proxy check. */
const stateColor = (a: AccountDetail) =>
  a.state === "Active"
    ? a.proof === "passed" ? "var(--healthy)" : a.proof === "failed" ? "var(--danger)" : "var(--text-3)"
    : a.state === "Stopped" ? "var(--text-3)" : "var(--warning)";

const stateText = (a: AccountDetail) =>
  a.state === "Active" && a.proof !== "passed"
    ? a.proof === "failed" ? vi.proofFailed : vi.proofUnknown
    : vi.states[a.state] ?? a.state;

interface Props {
  label: string;
  accounts: AccountDetail[];
  geoDb: GeoDbStatus;
  onProbe(id: string): Promise<void> | void;
  onEdit(a: AccountDetail): void;
  onGeoHelp(): void;
}

export function AccountList({ label, accounts, geoDb, onProbe, onEdit, onGeoHelp }: Props) {
  const [probing, setProbing] = useState<string | null>(null);
  const probe = async (id: string) => {
    setProbing(id);
    try {
      await onProbe(id);
    } finally {
      setProbing(null);
    }
  };
  return (
    <div>
      {geoDb !== "loaded" && (
        <div role="note" data-tone="info"
          style={{ display: "flex", alignItems: "center", gap: 8, margin: "4px 0", padding: "5px 10px", fontSize: 11,
            color: "var(--text-2)", background: "var(--elevated-pill)", border: "1px solid var(--border)", borderRadius: 6 }}>
          <Info size={13} color="var(--cyan)" aria-hidden />
          <span style={{ flex: 1 }}>{geoDb === "missing" ? vi.geoMissing : vi.geoBroken}</span>
          <button className="btn" style={{ height: 22, padding: "0 8px", fontSize: 11 }} onClick={onGeoHelp}>{vi.geoHowTo}</button>
        </div>
      )}
      <ul aria-label={`${vi.accountsOf} ${label}`}
        style={{ listStyle: "none", margin: "4px 0 0", padding: 0, maxHeight: 220, overflowY: "auto",
          display: "flex", flexDirection: "column", gap: 2 }}>
        {accounts.map((a) => (
          <li key={a.id} data-verdict={a.verdict} className="mono"
            style={{ display: "flex", flexWrap: "wrap", alignItems: "center", columnGap: 8, rowGap: 2,
              fontSize: 11, padding: "3px 12px", borderRadius: 6, background: "var(--card-bg)",
              boxShadow: a.verdict === "mismatch" ? "inset 2px 0 0 var(--warning)" : undefined }}>
            <span style={{ flex: "0 0 92px" }}>{a.id}</span>
            {a.planState === "sample" && <span className="pill" title={vi.sampleTip}>MẪU</span>}
            {a.planState === "excluded" && <span className="pill" style={{ color: "var(--warning)" }} title={a.excludeReason ?? ""}>LOẠI</span>}
            <span style={{ flex: "0 0 auto", display: "inline-flex", alignItems: "center", gap: 5 }}>
              <FlagCode code={a.region} />
              {a.verdict === "mismatch" && a.detected && (
                <>
                  <ArrowRight size={11} color="var(--warning)" aria-hidden />
                  <FlagCode code={a.detected} />
                </>
              )}
              {a.verdict === "match" && <Check size={12} color="var(--healthy)" aria-label={vi.geoMatch} />}
              {a.verdict === "unknown" && <span style={{ color: "var(--text-3)" }} title={vi.geoUnknown}>?</span>}
            </span>
            <span style={{ flex: 1, minWidth: 90, color: "var(--text-2)" }}>{a.endpoint}</span>
            {a.locked && <Lock size={11} color="var(--text-3)" aria-label={vi.locked} />}
            {a.blocked && <span style={{ color: "var(--warning)" }}>{vi.laneBlocked}</span>}
            <span style={{ color: stateColor(a), flex: "0 0 86px", textAlign: "right" }}>
              {stateText(a)}
            </span>
            <button className="icon-btn" style={{ width: 22, height: 22 }} disabled={probing === a.id}
              aria-label={`${vi.probe} ${a.id}`} title={vi.probe} onClick={() => void probe(a.id)}>
              <ScanSearch size={12} />
            </button>
            <button className="icon-btn" style={{ width: 22, height: 22 }}
              aria-label={`${vi.edit} ${a.id}`} title={vi.edit} onClick={() => onEdit(a)}>
              <Pencil size={12} />
            </button>
            {(a.verdict === "mismatch" || a.source === "probe") && (
              <span style={{ flexBasis: "100%", paddingLeft: 100, display: "flex", gap: 8,
                color: a.verdict === "mismatch" ? "var(--warning)" : "var(--text-3)" }}>
                {a.verdict === "mismatch" && a.detected && <span>[Khai: {a.region} | Thực: {a.detected}]</span>}
                {a.source === "probe" && <span style={{ color: "var(--cyan)" }}>{vi.viaProxy}{a.asn ? ` · ${a.asn}` : ""}</span>}
              </span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
