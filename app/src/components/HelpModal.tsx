import { useEffect, useState } from "react";
import type { AdvancedView, FleetApi } from "../api/types";
import { vi } from "../i18n/vi";
import { GeoPoolsPanel } from "./GeoPoolsPanel";
import { PoolMatchPanel } from "./PoolMatchPanel";

interface Props {
  trayOnMinimize: boolean;
  onToggleTray(on: boolean): void;
  api: FleetApi;
  lab: boolean;
  onToggleLab(on: boolean): void;
  onSync(): void;
  autoDns: boolean;
  onToggleAutoDns(on: boolean): void;
  accountsFile: string | null;
  onSetAccountsFile(path: string): void;
  onClose(): void;
}

export function HelpModal({ api, lab, onToggleLab, onSync, autoDns, onToggleAutoDns, trayOnMinimize, onToggleTray, accountsFile, onSetAccountsFile, onClose }: Props) {
  const [file, setFile] = useState(accountsFile ?? "");
  const [adv, setAdv] = useState<AdvancedView | null>(null);
  const [sub, setSub] = useState("");
  useEffect(() => { void api.getAdvanced().then(setAdv).catch(() => undefined); }, [api]);
  const saveSub = (url: string) => void api.setSubscription(url).then(() => { setSub(""); return api.getAdvanced().then(setAdv); });
  return (
    <div role="dialog" aria-modal="true" aria-label={vi.helpTitle}
      style={{ position: "absolute", inset: 0, background: "rgba(10,13,18,.82)", display: "grid", placeItems: "center", zIndex: 20 }}>
      <div className="card" style={{ width: 560, maxHeight: "calc(100% - 32px)", overflowY: "auto", padding: 16, background: "var(--window-bg)" }}>
        <div className="label">{vi.settings}</div>
        <div style={{ display: "flex", alignItems: "center", gap: 12, margin: "8px 0 4px" }}>
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 13, fontWeight: 600 }}>{vi.trayLabel}</div>
            <div style={{ fontSize: 11, color: "var(--text-2)" }}>{vi.trayHint}</div>
          </div>
          <button role="switch" aria-checked={trayOnMinimize} aria-label={vi.trayLabel}
            onClick={() => onToggleTray(!trayOnMinimize)}
            style={{ width: 44, height: 24, borderRadius: 999, border: "1px solid var(--border-strong)", padding: 2,
              background: trayOnMinimize ? "var(--healthy)" : "var(--elevated-pill)", display: "flex",
              justifyContent: trayOnMinimize ? "flex-end" : "flex-start" }}>
            <span style={{ width: 18, height: 18, borderRadius: "50%", background: "#F1F5F9" }} />
          </button>
        </div>
        <details style={{ marginTop: 12 }}>
          <summary style={{ cursor: "pointer", fontSize: 13, fontWeight: 600 }}>{vi.advancedTitle}</summary>
          <div style={{ fontSize: 11, color: "var(--text-2)", marginTop: 4 }}>{vi.advancedHint}</div>
        <div style={{ margin: "10px 0 4px" }}>
          <div style={{ fontSize: 13, fontWeight: 600 }}>{vi.subscriptionLabel}</div>
          <div style={{ fontSize: 11, color: "var(--text-2)" }}>{vi.subscriptionHint}</div>
          {adv?.hasSubscription && <div className="mono" style={{ fontSize: 11, marginTop: 4 }}>{adv.subscriptions.join(" · ")}</div>}
          <div style={{ display: "flex", gap: 6, marginTop: 6 }}>
            <input aria-label={vi.subscriptionLabel} value={sub} onChange={(e) => setSub(e.target.value)} placeholder="https://…" className="mono"
              style={{ flex: 1, background: "var(--elevated-pill)", color: "var(--text)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "4px 8px", fontSize: 12 }} />
            <button className="btn" onClick={() => saveSub(sub.trim())} disabled={!sub.trim()}>{vi.subscriptionSave}</button>
            {adv?.hasSubscription && <button className="btn" onClick={() => saveSub("")}>{vi.subscriptionClear}</button>}
          </div>
        </div>
        {([
          [vi.labLabel, vi.labHint, lab, onToggleLab],
          [vi.autoDnsLabel, vi.autoDnsHint, autoDns, onToggleAutoDns],
        ] as const).map(([label, hint, on, set]) => (
          <div key={label} style={{ display: "flex", alignItems: "center", gap: 12, margin: "8px 0 4px" }}>
            <div style={{ flex: 1 }}>
              <div style={{ fontSize: 13, fontWeight: 600 }}>{label}</div>
              <div style={{ fontSize: 11, color: "var(--text-2)" }}>{hint}</div>
            </div>
            <button role="switch" aria-checked={on} aria-label={label} onClick={() => set(!on)}
              style={{ width: 44, height: 24, borderRadius: 999, border: "1px solid var(--border-strong)", padding: 2,
                background: on ? "var(--healthy)" : "var(--elevated-pill)", display: "flex", justifyContent: on ? "flex-end" : "flex-start" }}>
              <span style={{ width: 18, height: 18, borderRadius: "50%", background: "#F1F5F9" }} />
            </button>
          </div>
        ))}
        <PoolMatchPanel api={api} />
        <div style={{ margin: "10px 0 4px" }}>
          <div style={{ fontSize: 13, fontWeight: 600 }}>{vi.accountsFileLabel}</div>
          <div style={{ fontSize: 11, color: "var(--text-2)" }}>{vi.accountsFileHint}</div>
          <div style={{ display: "flex", gap: 6, marginTop: 6 }}>
            <input aria-label={vi.accountsFileLabel} value={file} onChange={(e) => setFile(e.target.value)}
              placeholder="docs\\accounts.yaml" className="mono"
              style={{ flex: 1, background: "var(--elevated-pill)", color: "var(--text)", border: "1px solid var(--border-strong)", borderRadius: 6, padding: "4px 8px", fontSize: 12 }} />
            <button className="btn" onClick={() => onSetAccountsFile(file)}>{vi.accountsFileApply}</button>
          </div>
        </div>
        <GeoPoolsPanel api={api} />
          <div style={{ marginTop: 10 }}>
            <button className="btn" onClick={onSync}>{vi.syncPresetAdvanced}</button>
          </div>
          {adv && <div style={{ fontSize: 10, color: "var(--text-2)", marginTop: 10 }}>{adv.attribution}</div>}
        </details>
        <div className="label" style={{ marginTop: 14 }}>{vi.helpTitle}</div>
        {vi.helpSections.map(([h, body]) => (
          <div key={h} style={{ marginTop: 12 }}>
            <div style={{ fontSize: 13, fontWeight: 600 }}>{h}</div>
            <div style={{ fontSize: 12, color: "var(--text-2)", lineHeight: 1.5 }}>{body}</div>
          </div>
        ))}
        <div style={{ display: "flex", justifyContent: "flex-end", marginTop: 14 }}>
          <button className="btn primary" onClick={onClose}>{vi.closeDialog}</button>
        </div>
      </div>
    </div>
  );
}
