import { createStore } from "zustand/vanilla";
import { useStore } from "zustand";
import type {
  AccountDetail, DryRunResult, EditPayload, EditPreview, FleetApi, FleetSnapshot, PendingAction, ViewMode,
} from "../api/types";

export interface ModalState {
  action: PendingAction;
  result: DryRunResult;
  stage: "preview" | "applied";
}

export interface EditorState {
  account: AccountDetail;
  stage: "form" | "preview" | "applied";
  /** The payload that produced `preview`: applying sends exactly this. */
  draft: EditPayload | null;
  preview: EditPreview | null;
  needsConfirm: boolean;
  error: string | null;
}

export interface FleetState {
  snapshot: FleetSnapshot | null;
  error: string | null;
  modal: ModalState | null;
  lastApplied: PendingAction | null;
  viewMode: ViewMode;
  alwaysOnTop: boolean;
  trayOnMinimize: boolean;
  partialOptIn: boolean;
  autoDns: boolean;
  accountsFile: string | null;
  /** One-line confirmation after a one-click action (e.g. turning the fleet on). */
  notice: string | null;
  /** Inline progress while the one-switch ON runs ("Đang tìm proxy…"); never a dialog. */
  starting: string | null;
  /** Inline reason when ON could not start (never a dialog). */
  autoError: string | null;
  lab: boolean;
  editor: EditorState | null;
  load(): Promise<void>;
  loadWindowState(): Promise<void>;
  request(a: PendingAction): Promise<void>;
  confirm(): Promise<void>;
  cancel(): void;
  rollbackLast(): Promise<void>;
  setViewMode(mode: ViewMode): Promise<void>;
  setAlwaysOnTop(on: boolean): Promise<void>;
  setTrayOnMinimize(on: boolean): Promise<void>;
  setAccountsFile(path: string): Promise<void>;
  setPartialOptIn(on: boolean): Promise<void>;
  setAutoDns(on: boolean): Promise<void>;
  setNotice(message: string | null): void;
  setProgress(message: string): void;
  startAuto(): Promise<void>;
  setLab(on: boolean): Promise<void>;
  minimize(): Promise<void>;
  probe(id: string): Promise<void>;
  openEditor(account: AccountDetail): void;
  closeEditor(): void;
  previewEdit(fields: Omit<EditPayload, "id">): Promise<void>;
  applyEdit(): Promise<void>;
  undoEdit(): Promise<void>;
}

/** The last snapshot once the backend stopped answering: nothing in it may stay green. */
function unproven(s: FleetSnapshot): FleetSnapshot {
  return {
    ...s,
    light: s.fleetOn ? "red" : "off",
    engineNote: "Không đọc được trạng thái, số liệu bên dưới có thể đã cũ.",
    online: 0,
    pingMs: null,
    rulesApplied: 0,
    systemHealthPct: 0,
    accountList: s.accountList.map((a) => ({ ...a, proof: "unknown" as const })),
    badges: { ...s.badges, wfpActive: false },
    muse: { ...s.muse, healthy: 0 },
    social: {
      ...s.social,
      networks: s.social.networks.map((n) => ({ ...n, healthy: 0 })),
      matrix: s.social.matrix.map((d) => (d === "ok" ? "idle" as const : d)),
    },
    killSwitch: { ...s.killSwitch, armed: false },
  };
}

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function createFleetStore(api: FleetApi) {
  // Snapshots can overtake each other; one that was asked for earlier must not replace a newer one.
  let asked = 0;
  let shown = 0;
  return createStore<FleetState>((set, get) => ({
    snapshot: null,
    error: null,
    modal: null,
    lastApplied: null,
    viewMode: "full",
    alwaysOnTop: false,
    trayOnMinimize: false,
    partialOptIn: false,
    autoDns: true,
    accountsFile: null,
    notice: null,
    starting: null,
    autoError: null,
    lab: false,
    editor: null,

    async load() {
      const mine = ++asked;
      try {
        const snapshot = await api.getSnapshot();
        if (mine < shown) return;
        shown = mine;
        set({ snapshot, error: null });
      } catch (e) {
        if (mine < shown) return;
        shown = mine;
        const old = get().snapshot;
        set({ error: msg(e), snapshot: old && unproven(old) });
      }
    },

    async loadWindowState() {
      try {
        const w = await api.getWindowState();
        set({ viewMode: w.viewMode, alwaysOnTop: w.alwaysOnTop, trayOnMinimize: w.trayOnMinimize, partialOptIn: w.partialOptIn ?? false, autoDns: w.autoDns ?? true, lab: w.lab ?? false, accountsFile: w.accountsFile ?? null });
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async request(action) {
      try {
        set({ notice: null });
        if (action.kind === "toggleFleet") {
          // v0.1.4: ON never opens a dialog. Harvest/match/start run in the background and the
          // outcome is an inline line; OFF is one click as before.
          if (action.on) {
            await get().startAuto();
            return;
          }
          set({ autoError: null, starting: null });
          await api.apply(action);
          set({ lastApplied: action, error: null, notice: "Đã tắt đội tài khoản." });
          await get().load();
          return;
        }
        const result = await api.dryRun(action);
        set({ modal: { action, result, stage: "preview" }, error: null });
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    setProgress(message) {
      if (get().starting !== null) set({ starting: message });
    },

    async startAuto() {
      if (get().starting !== null) return;
      set({ starting: "Đang chuẩn bị proxy…", autoError: null, notice: null, error: null });
      try {
        const r = await api.autoOn();
        if (r.ok) {
          const extra = r.excluded ? ` (${r.excluded} tài khoản chưa sẵn sàng bị loại)` : "";
          set({ starting: null, lastApplied: { kind: "toggleFleet", on: true }, notice: `Đã bật đội tài khoản${extra}. Đèn chỉ xanh khi đã đi qua proxy thành công.` });
        } else {
          set({ starting: null, autoError: r.message ?? "Chưa bật được." });
        }
        await get().load();
      } catch (e) {
        set({ starting: null, error: msg(e) });
      }
    },

    async setLab(on) {
      try {
        await api.setLab(on);
        set({ lab: on });
        await get().load();
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async confirm() {
      const m = get().modal;
      if (!m || m.stage !== "preview" || !m.result.ok || m.result.issues.length > 0) return;
      try {
        await api.apply(m.action);
        set({ modal: { ...m, stage: "applied" }, lastApplied: m.action });
        await get().load();
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    cancel() {
      set({ modal: null });
    },

    async rollbackLast() {
      const a = get().lastApplied;
      if (!a) return;
      try {
        await api.rollback(a);
        set({ lastApplied: null, modal: null });
        await get().load();
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async setViewMode(mode) {
      try {
        await api.setViewMode(mode);
        set({ viewMode: mode });
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async setAlwaysOnTop(on) {
      try {
        await api.setAlwaysOnTop(on);
        set({ alwaysOnTop: on });
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async setPartialOptIn(on) {
      try {
        await api.setPartialOptIn(on);
        set({ partialOptIn: on });
        await get().load();
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async setAutoDns(on) {
      try {
        await api.setAutoDns(on);
        set({ autoDns: on });
        await get().load();
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    setNotice(message) {
      set({ notice: message });
    },

    async setAccountsFile(path) {
      try {
        await api.setAccountsFile(path);
        set({ accountsFile: path.trim() || null });
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async setTrayOnMinimize(on) {
      try {
        await api.setTrayOnMinimize(on);
        set({ trayOnMinimize: on });
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async minimize() {
      try {
        await api.minimizeWindow();
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async probe(id) {
      try {
        await api.probeAccount(id);
        await get().load();
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    openEditor(account) {
      set({ editor: { account, stage: "form", draft: null, preview: null, needsConfirm: false, error: null } });
    },

    closeEditor() {
      set({ editor: null });
    },

    async previewEdit(fields) {
      const ed = get().editor;
      if (!ed) return;
      const draft: EditPayload = { id: ed.account.id, ...fields };
      try {
        const preview = await api.editPreview(draft);
        if (preview.needsConfirm) {
          set({ editor: { ...ed, stage: "form", draft: null, preview: null, needsConfirm: true, error: preview.error ?? null } });
        } else if (preview.error) {
          set({ editor: { ...ed, stage: "form", draft: null, preview: null, needsConfirm: false, error: preview.error } });
        } else {
          set({ editor: { ...ed, stage: "preview", draft, preview, needsConfirm: ed.needsConfirm, error: null } });
        }
      } catch (e) {
        set({ editor: { ...ed, error: msg(e) } });
      }
    },

    async applyEdit() {
      const ed = get().editor;
      if (!ed || ed.stage !== "preview" || !ed.preview?.ok || !ed.draft) return;
      try {
        await api.editApply(ed.draft);
        set({ editor: { ...ed, stage: "applied", error: null } });
        await get().load();
      } catch (e) {
        set({ editor: { ...ed, error: msg(e) } });
      }
    },

    async undoEdit() {
      try {
        await api.editUndo();
        set({ editor: null });
        await get().load();
      } catch (e) {
        const ed = get().editor;
        if (ed) set({ editor: { ...ed, error: msg(e) } });
        else set({ error: msg(e) });
      }
    },
  }));
}

export type FleetStore = ReturnType<typeof createFleetStore>;
export function useFleet<T>(store: FleetStore, sel: (s: FleetState) => T): T {
  return useStore(store, sel);
}
