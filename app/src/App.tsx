import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { FleetApi } from "./api/types";
import { createFleetStore, useFleet } from "./store/fleet";
import { vi } from "./i18n/vi";
import { TopCapsule } from "./components/TopCapsule";
import { CompactCard } from "./components/CompactCard";
import { GlobalFleetHero } from "./components/GlobalFleetHero";
import { MuseClusterCard } from "./components/MuseClusterCard";
import { SocialFleetSection } from "./components/SocialFleetSection";
import { KillSwitchCard } from "./components/KillSwitchCard";
import { DryRunDiffModal } from "./components/DryRunDiffModal";
import { EditAccountModal } from "./components/EditAccountModal";
import { HelpModal } from "./components/HelpModal";

export function App({ api, onClose }: { api: FleetApi; onClose?: () => void }) {
  const store = useMemo(() => createFleetStore(api), [api]);
  const s = useFleet(store, (x) => x.snapshot);
  const viewMode = useFleet(store, (x) => x.viewMode);
  const pinned = useFleet(store, (x) => x.alwaysOnTop);
  const tray = useFleet(store, (x) => x.trayOnMinimize);
  const accountsFile = useFleet(store, (x) => x.accountsFile);
  const modal = useFleet(store, (x) => x.modal);
  const editor = useFleet(store, (x) => x.editor);
  const error = useFleet(store, (x) => x.error);
  const notice = useFleet(store, (x) => x.notice);
  const autoDns = useFleet(store, (x) => x.autoDns);
  const lastApplied = useFleet(store, (x) => x.lastApplied);
  const starting = useFleet(store, (x) => x.starting);
  const autoError = useFleet(store, (x) => x.autoError);
  const lab = useFleet(store, (x) => x.lab);
  const [diag, setDiag] = useState<string | null>(null);
  const [help, setHelp] = useState(false);
  const st = store.getState();
  const compact = viewMode === "compact_14";
  const loadPool = useCallback(() => api.getPool(), [api]);
  const close = () => {
    void api.closeWindow();
    onClose?.();
  };

  useEffect(() => {
    void store.getState().loadWindowState();
    void store.getState().load();
    const t = setInterval(() => void store.getState().load(), 5000);
    return () => clearInterval(t);
  }, [store]);

  // Backend toasts, e.g. "Đã tắt VPN và dọn WFP" right before the app exits.
  useEffect(() => {
    let off: (() => void) | undefined;
    void api.onToast?.((m) => store.getState().setNotice(m)).then((u) => { off = u; });
    return () => off?.();
  }, [api, store]);

  // The engine died, came back or isolated an account: show it now, not at the next poll.
  useEffect(() => {
    let off: (() => void) | undefined;
    void api.onChanged?.(() => void store.getState().load()).then((u) => { off = u; });
    return () => off?.();
  }, [api, store]);

  // Progress lines of the one-switch ON ("Đang tìm proxy…") appear inline under the switch.
  useEffect(() => {
    let off: (() => void) | undefined;
    void api.onProgress?.((m) => store.getState().setProgress(m)).then((u) => { off = u; });
    return () => off?.();
  }, [api, store]);

  // Full mode hugs its content: the OS window height follows the content (clamped by the backend).
  const winRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = winRef.current;
    if (compact || !el || typeof ResizeObserver === "undefined") return;
    let last = 0;
    const report = () => {
      const h = Math.ceil(el.getBoundingClientRect().height);
      if (h > 0 && h !== last) {
        last = h;
        void api.fitHeight(h);
      }
    };
    const ro = new ResizeObserver(report);
    ro.observe(el);
    report();
    return () => ro.disconnect();
  }, [api, compact]);

  const probe = (id: string) => st.probe(id);
  const toggleFleet = (on: boolean) => void st.request({ kind: "toggleFleet", on });

  return (
    <div ref={winRef} className={`window${compact ? " compact" : ""}`} style={{ position: "relative" }}>
      {compact ? (
        <CompactCard snapshot={s} pinned={pinned} onToggleFleet={toggleFleet}
          onRestore={() => void st.setViewMode("full")} onPin={(on) => void st.setAlwaysOnTop(on)}
          onMinimize={() => void st.minimize()} onClose={close} />
      ) : (
        <>
          <TopCapsule snapshot={s} onCompact={() => void st.setViewMode("compact_14")}
            onMinimize={() => void st.minimize()} onClose={close} onHelp={() => setHelp(true)} />
          {s ? (
            <>
              <GlobalFleetHero s={s} onToggle={toggleFleet} starting={starting} />
              <MuseClusterCard s={s.muse} geoDb={s.geoDb} onProbe={probe} onEdit={st.openEditor} onGeoHelp={() => setHelp(true)}
                accounts={s.accountList.filter((a) => a.group === "muse")} />
              <SocialFleetSection s={s.social} accounts={s.accountList} geoDb={s.geoDb}
                onProbe={probe} onEdit={st.openEditor} onGeoHelp={() => setHelp(true)}
                onRetry={(network) => void st.request({ kind: "retryQuarantine", network })} />
              <KillSwitchCard k={s.killSwitch} leakGuard={s.leakGuard} healthPct={s.systemHealthPct} tailscalePrefix={s.badges.tailscalePrefix}
                onCleanup={() => void st.request({ kind: "wfpCleanup" })}
                onDiags={() => void api.diagnostics().then(setDiag)} />
              {diag && <div className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>{diag}</div>}
            </>
          ) : <div className="label">{vi.loading}</div>}
        </>
      )}
      {s?.partial && (s.partial.excluded > 0 || s.partial.sample > 0) && !compact && (
        <div role="note" data-tone="warning" style={{ padding: "6px 10px", fontSize: 11, borderRadius: 8, color: "var(--warning)", background: "rgba(251,191,36,.10)", border: "1px solid var(--warning)" }}>
          {vi.partialBanner(s.partial.excluded, s.partial.sample)}
        </div>
      )}
      {lab && !compact && (
        <div role="note" data-tone="warning" style={{ padding: "6px 10px", fontSize: 11, borderRadius: 8, color: "var(--warning)", background: "rgba(251,191,36,.10)", border: "1px solid var(--warning)" }}>
          {vi.labBanner}
        </div>
      )}
      {compact && starting && <div role="status" className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>{starting}</div>}
      {autoError && <div role="status" data-tone="warning" className="mono" style={{ fontSize: 11, color: "var(--warning)" }}>{autoError}</div>}
      {notice && <div role="status" className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>{notice}</div>}
      {error && <div role="alert" className="mono" style={{ fontSize: 11, color: "var(--danger)" }}>{vi.errorPrefix}: {error}</div>}
      {help && !compact && (
        <HelpModal api={api} lab={lab} onToggleLab={(on) => void st.setLab(on)} onSync={() => { setHelp(false); void st.request({ kind: "syncPreset" }); }} autoDns={autoDns} onToggleAutoDns={(on) => void st.setAutoDns(on)} trayOnMinimize={tray} onToggleTray={(on) => void st.setTrayOnMinimize(on)} accountsFile={accountsFile} onSetAccountsFile={(p) => void st.setAccountsFile(p)} onClose={() => setHelp(false)} />
      )}
      {editor && !compact && (
        <EditAccountModal editor={editor} loadPool={loadPool}
          onPreview={(f) => void st.previewEdit(f)}
          onBack={() => st.openEditor(editor.account)}
          onApply={() => void st.applyEdit()} onUndo={() => void st.undoEdit()} onClose={st.closeEditor} />
      )}
      {modal && (
        <DryRunDiffModal modal={modal} canRollback={lastApplied !== null}
          onConfirm={() => void st.confirm()} onCancel={st.cancel} onRollback={() => void st.rollbackLast()}
          onFix={(id) => {
            const acc = s?.accountList.find((x) => x.id === id);
            if (acc) {
              st.cancel();
              st.openEditor(acc);
            }
          }}
          onRetry={() => void st.request(modal.action)} />
      )}
    </div>
  );
}
