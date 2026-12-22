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
  /** Open the account editor for a blocking issue "<id>: ..." (quick fix). */
  onFix?(accountId: string): void;
  /** Run the preview again after fixing. */
  onRetry?(): void;
  /** One-time opt-in: run only the safe accounts and leave the broken ones out. */
  onPartial?(): void;
}

/** "<id>: reason" to its parts; the reason of every host-name problem is the same sentence. */
function parseIssue(x: string): { id: string | null; reason: string } {
  const m = /^([\w.-]+):\s(.*)$/s.exec(x);
  return m ? { id: m[1]!, reason: m[2]! } : { id: null, reason: x };
}

function groupIssues(issues: string[]): { title: string; hint: string; items: { id: string | null; text: string }[] }[] {
  const groups = new Map<string, { title: string; hint: string; items: { id: string | null; text: string }[] }>();
  for (const x of issues) {
    const { id, reason } = parseIssue(x);
    const isHost = /tên miền|resolved_ip|not an IP literal/i.test(reason);
    const key = isHost ? "host" : reason;
    const g = groups.get(key) ?? (isHost
      ? { title: vi.issueHostTitle, hint: vi.issueHostHint, items: [] }
      : { title: reason, hint: "", items: [] });
    g.items.push({ id, text: id ?? reason });
    groups.set(key, g);
  }
  return [...groups.values()];
}

export function DryRunDiffModal({ modal, canRollback, onConfirm, onCancel, onRollback, onFix, onRetry, onPartial }: Props) {
  const { result, stage, action } = modal;
  const issues = result.issues;
  const warnings = result.warnings ?? [];
  const blocked = !result.ok || issues.length > 0;
  const groups = groupIssues(issues);
  return (
    <div role="dialog" aria-modal="true" aria-label={vi.modalTitle}
      style={{ position: "absolute", inset: 0, background: "rgba(10,13,18,.82)", display: "grid", placeItems: "center", zIndex: 10, padding: 8 }}>
      {/* one card, one scrollbar: summary first, details folded */}
      <div className="card" style={{ width: "min(520px, 100%)", maxHeight: "100%", overflowY: "auto", padding: 16, background: "var(--window-bg)" }}>
        <div className="label">{stage === "applied" ? vi.modalApplied : vi.modalTitle}</div>
        <div style={{ fontSize: 15, fontWeight: 600, margin: "4px 0 8px" }}>{actionTitle(action)}</div>

        {stage === "preview" && (
          blocked ? (
            <div role="alert" style={{ padding: "8px 10px", borderRadius: 8, background: "rgba(248,113,113,.10)", border: "1px solid var(--danger)" }}>
              <div style={{ fontSize: 13, fontWeight: 600, color: "var(--danger)" }}>{vi.blockedHeadline(issues.length)}</div>
              <div style={{ fontSize: 12, color: "var(--text-2)", marginTop: 2 }}>{vi.blockedWhyShort}</div>
            </div>
          ) : (
            <div style={{ padding: "8px 10px", borderRadius: 8, background: "rgba(52,211,153,.10)", border: "1px solid var(--healthy)", fontSize: 13, color: "var(--healthy)" }}>
              {vi.readyHeadline}
            </div>
          )
        )}

        {groups.map((g) => (
          <div key={g.title} style={{ marginTop: 10 }}>
            <div style={{ fontSize: 12, fontWeight: 600 }}>{g.title} <span style={{ color: "var(--text-3)" }}>({g.items.length})</span></div>
            {g.hint && <div style={{ fontSize: 11, color: "var(--text-2)", margin: "2px 0 6px" }}>{g.hint}</div>}
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {g.items.map((it) => (
                <span key={it.text} style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "2px 4px 2px 8px", borderRadius: 6, background: "var(--elevated-pill)", border: "1px solid var(--border)" }}>
                  <span className="mono" style={{ fontSize: 11 }}>{it.text}</span>
                  {it.id && onFix && <button className="btn" style={{ height: 22, padding: "0 8px", fontSize: 11 }} onClick={() => onFix(it.id!)}>{vi.quickFix}</button>}
                </span>
              ))}
            </div>
          </div>
        ))}

        {warnings.length > 0 && (
          <details style={{ marginTop: 10 }}>
            <summary style={{ fontSize: 12, color: "var(--warning)", cursor: "pointer" }}>{vi.warningsFold(warnings.length)}</summary>
            {warnings.map((w) => <div key={w} className="mono" style={{ marginTop: 4, fontSize: 11, color: "var(--text-2)" }}>{w}</div>)}
          </details>
        )}

        <details style={{ marginTop: 10 }}>
          <summary style={{ fontSize: 12, color: "var(--text-2)", cursor: "pointer" }}>{vi.technicalFold}</summary>
          <div className="mono" style={{ marginTop: 6, padding: 10, borderRadius: 8, background: "var(--sub-row-bg)", fontSize: 11, lineHeight: 1.6, overflowX: "auto" }}>
            {result.lines.map((l, i) => (
              <div key={i} data-op={l.op} style={{ color: color[l.op], whiteSpace: "pre" }}>{sign[l.op]} {l.rule}</div>
            ))}
          </div>
        </details>

        <div style={{ marginTop: 10, fontSize: 11, color: "var(--text-2)" }}>✓ {result.rails.join(" · ")}</div>

        <div style={{ display: "flex", justifyContent: "flex-end", flexWrap: "wrap", gap: 8, marginTop: 14 }}>
          {stage === "preview" ? (
            <>
              <button className="btn" onClick={onCancel}>{vi.cancel}</button>
              {blocked && onRetry && <button className="btn" onClick={onRetry}>{vi.retryPreview}</button>}
              {blocked && onPartial && issues.length > 0 && (
                <button className="btn" onClick={onPartial} title={vi.partialHint}>{vi.partialButton(issues.length)}</button>
              )}
              <button className="btn primary" disabled={blocked} onClick={onConfirm}
                title={blocked ? vi.applyLockedWhy : undefined}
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
