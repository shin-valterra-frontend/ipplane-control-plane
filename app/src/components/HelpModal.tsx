import { vi } from "../i18n/vi";

export function HelpModal({ onClose }: { onClose(): void }) {
  return (
    <div role="dialog" aria-modal="true" aria-label={vi.helpTitle}
      style={{ position: "absolute", inset: 0, background: "rgba(10,13,18,.82)", display: "grid", placeItems: "center", zIndex: 20 }}>
      <div className="card" style={{ width: 560, maxHeight: 820, overflowY: "auto", padding: 16, background: "var(--window-bg)" }}>
        <div className="label">{vi.helpTitle}</div>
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
