import { useCallback, useEffect, useMemo, useState } from "react";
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
  const lastApplied = useFleet(store, (x) => x.lastApplied);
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

  const probe = (id: string) => st.probe(id);
  const toggleFleet = (on: boolean) => void st.request({ kind: "toggleFleet", on });

  return (
    <div className={`window${compact ? " compact" : ""}`} style={{ position: "relative" }}>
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
              <GlobalFleetHero s={s} onToggle={toggleFleet} />
              <MuseClusterCard s={s.muse} geoDb={s.geoDb} onProbe={probe} onEdit={st.openEditor} onGeoHelp={() => setHelp(true)}
                accounts={s.accountList.filter((a) => a.group === "muse")} />
              <SocialFleetSection s={s.social} accounts={s.accountList} geoDb={s.geoDb}
                onProbe={probe} onEdit={st.openEditor} onGeoHelp={() => setHelp(true)}
                onSync={() => void st.request({ kind: "syncPreset" })}
                onDryRun={() => void st.request({ kind: "syncPreset" })}
                onRetry={(network) => void st.request({ kind: "retryQuarantine", network })} />
              <KillSwitchCard k={s.killSwitch} healthPct={s.systemHealthPct}
                onCleanup={() => void st.request({ kind: "wfpCleanup" })}
                onDiags={() => void api.diagnostics().then(setDiag)} />
              {diag && <div className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>{diag}</div>}
            </>
          ) : <div className="label">{vi.loading}</div>}
        </>
      )}
      {error && <div role="alert" className="mono" style={{ fontSize: 11, color: "var(--danger)" }}>{vi.errorPrefix}: {error}</div>}
      {help && !compact && (
        <HelpModal trayOnMinimize={tray} onToggleTray={(on) => void st.setTrayOnMinimize(on)} accountsFile={accountsFile} onSetAccountsFile={(p) => void st.setAccountsFile(p)} onClose={() => setHelp(false)} />
      )}
      {editor && !compact && (
        <EditAccountModal editor={editor} loadPool={loadPool}
          onPreview={(f) => void st.previewEdit(f)}
          onBack={() => st.openEditor(editor.account)}
          onApply={() => void st.applyEdit()} onUndo={() => void st.undoEdit()} onClose={st.closeEditor} />
      )}
      {modal && (
        <DryRunDiffModal modal={modal} canRollback={lastApplied !== null}
          onConfirm={() => void st.confirm()} onCancel={st.cancel} onRollback={() => void st.rollbackLast()} />
      )}
    </div>
  );
}
