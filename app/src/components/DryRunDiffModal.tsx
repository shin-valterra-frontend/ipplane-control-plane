import type { PendingAction } from "../api/types";
import type { ModalState } from "../store/fleet";
import { vi } from "../i18n/vi";

export function actionTitle(a: PendingAction): string {
  const t = vi.actions;
  switch (a.kind) {
    case "syncPreset": return t.syncPreset;
    case "toggleFleet": return a.on ? t.toggleFleetOn : t.toggleFleetOff;
    case "setBlock": return a.on ? t.blockOn : t.blockOff;
    case "wfpCleanup": return t.wfpCleanup;
    case "retryQuarantine": return t.retryQuarantine;
  }
}

const sign = { add: "+", remove: "−", keep: " " } as const;
const color = { add: "var(--healthy)", remove: "var(--danger)", keep: "var(--text-3)" } as const;

interface Props {
  modal: ModalState;
  canRollback: boolean;
  onConfirm(): void;
  onCancel(): void;
  onRollback(): void;
}

export function DryRunDiffModal({ modal, canRollback, onConfirm, onCancel, onRollback }: Props) {
  const { result, stage, action } = modal;
  const blocked = !result.ok || result.issues.length > 0;
  return (
    <div role="dialog" aria-modal="true" aria-label={vi.modalTitle}
      style={{ position: "absolute", inset: 0, background: "rgba(10,13,18,.82)", display: "grid", placeItems: "center", zIndex: 10, padding: 8 }}>
      <div className="card" style={{ width: "min(520px, 100%)", maxHeight: "100%", overflowY: "auto", padding: 16, background: "var(--window-bg)" }}>
        <div className="label">{stage === "applied" ? vi.modalApplied : vi.modalTitle}</div>
        <div style={{ fontSize: 14, fontWeight: 600, margin: "4px 0 10px" }}>{actionTitle(action)}</div>
        <pre className="mono" style={{ margin: 0, padding: 10, borderRadius: 8, background: "var(--sub-row-bg)",
          fontSize: 11, lineHeight: 1.6, maxHeight: 220, overflow: "auto" }}>
          {result.lines.map((l, i) => (
            <div key={i} data-op={l.op} style={{ color: color[l.op] }}>{sign[l.op]} {l.rule}</div>
          ))}
        </pre>
        {result.issues.length > 0 && (
          <div role="alert" style={{ marginTop: 10, fontSize: 12, color: "var(--danger)" }}>
            <div className="label">{vi.issues}</div>
            {result.issues.map((x) => <div key={x} className="mono">{x}</div>)}
          </div>
        )}
        {(result.warnings ?? []).map((w) => (
          <div key={w} className="mono" style={{ marginTop: 6, fontSize: 11, color: "var(--warning)" }}>{w}</div>
        ))}
        <div style={{ marginTop: 10 }}>
          <div className="label">{vi.rails}</div>
          {result.rails.map((r) => <div key={r} style={{ fontSize: 11, color: "var(--text-2)" }}>✓ {r}</div>)}
        </div>
        <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 14 }}>
          {stage === "preview" ? (
            <>
              <button className="btn" onClick={onCancel}>{vi.cancel}</button>
              <button className="btn primary" disabled={blocked} onClick={onConfirm}
                style={{ opacity: blocked ? 0.4 : 1 }}>{vi.apply}</button>
            </>
          ) : (
            <>
              {canRollback && <button className="btn" onClick={onRollback}
                style={{ borderColor: "var(--warning)", color: "var(--warning)" }}>{vi.rollback}</button>}
              <button className="btn primary" onClick={onCancel}>{vi.closeDialog}</button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
