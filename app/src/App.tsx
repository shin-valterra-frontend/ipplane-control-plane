import { useEffect, useMemo, useState } from "react";
import type { FleetApi } from "./api/types";
import { createFleetStore, useFleet } from "./store/fleet";
import { vi } from "./i18n/vi";
import { TopCapsule } from "./components/TopCapsule";
import { GlobalFleetHero } from "./components/GlobalFleetHero";
import { MuseClusterCard } from "./components/MuseClusterCard";
import { SocialFleetSection } from "./components/SocialFleetSection";
import { KillSwitchCard } from "./components/KillSwitchCard";
import { DryRunDiffModal } from "./components/DryRunDiffModal";
import { HelpModal } from "./components/HelpModal";

export function App({ api, onClose = () => window.close() }: { api: FleetApi; onClose?: () => void }) {
  const store = useMemo(() => createFleetStore(api), [api]);
  const s = useFleet(store, (x) => x.snapshot);
  const mini = useFleet(store, (x) => x.mini);
  const modal = useFleet(store, (x) => x.modal);
  const error = useFleet(store, (x) => x.error);
  const lastApplied = useFleet(store, (x) => x.lastApplied);
  const [diag, setDiag] = useState<string | null>(null);
  const [help, setHelp] = useState(false);
  const st = store.getState();

  useEffect(() => {
    void store.getState().load();
    const t = setInterval(() => void store.getState().load(), 5000);
    return () => clearInterval(t);
  }, [store]);

  return (
    <div className={`window${mini ? " mini" : ""}`} style={{ position: "relative" }}>
      <TopCapsule snapshot={s} mini={mini} onMini={st.setMini} onClose={onClose} onHelp={() => setHelp(true)} />
      {!mini && (s ? (
        <>
          <GlobalFleetHero s={s} onToggle={(on) => void st.request({ kind: "toggleFleet", on })} />
          <MuseClusterCard s={s.muse} accounts={s.accountList.filter((a) => a.group === "muse")} />
          <SocialFleetSection s={s.social} accounts={s.accountList}
            onSync={() => void st.request({ kind: "syncPreset" })}
            onDryRun={() => void st.request({ kind: "syncPreset" })}
            onRetry={(network) => void st.request({ kind: "retryQuarantine", network })} />
          <KillSwitchCard k={s.killSwitch} healthPct={s.systemHealthPct}
            onCleanup={() => void st.request({ kind: "wfpCleanup" })}
            onDiags={() => void api.diagnostics().then(setDiag)} />
          {diag && <div className="mono" style={{ fontSize: 11, color: "var(--text-2)" }}>{diag}</div>}
        </>
      ) : <div className="label">{vi.loading}</div>)}
      {error && <div role="alert" className="mono" style={{ fontSize: 11, color: "var(--danger)" }}>{vi.errorPrefix}: {error}</div>}
      {help && <HelpModal onClose={() => setHelp(false)} />}
      {modal && !mini && (
        <DryRunDiffModal modal={modal} canRollback={lastApplied !== null}
          onConfirm={() => void st.confirm()} onCancel={st.cancel} onRollback={() => void st.rollbackLast()} />
      )}
    </div>
  );
}
