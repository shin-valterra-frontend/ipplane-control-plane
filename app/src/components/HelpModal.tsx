import { vi } from "../i18n/vi";

interface Props {
  trayOnMinimize: boolean;
  onToggleTray(on: boolean): void;
  onClose(): void;
}

export function HelpModal({ trayOnMinimize, onToggleTray, onClose }: Props) {
  return (
    <div role="dialog" aria-modal="true" aria-label={vi.helpTitle}
      style={{ position: "absolute", inset: 0, background: "rgba(10,13,18,.82)", display: "grid", placeItems: "center", zIndex: 20 }}>
      <div className="card" style={{ width: 560, maxHeight: 820, overflowY: "auto", padding: 16, background: "var(--window-bg)" }}>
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
