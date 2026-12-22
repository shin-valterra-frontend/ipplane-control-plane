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
  minimize(): Promise<void>;
  probe(id: string): Promise<void>;
  openEditor(account: AccountDetail): void;
  closeEditor(): void;
  previewEdit(fields: Omit<EditPayload, "id">): Promise<void>;
  applyEdit(): Promise<void>;
  undoEdit(): Promise<void>;
}

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function createFleetStore(api: FleetApi) {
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
    editor: null,

    async load() {
      try {
        set({ snapshot: await api.getSnapshot(), error: null });
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async loadWindowState() {
      try {
        const w = await api.getWindowState();
        set({ viewMode: w.viewMode, alwaysOnTop: w.alwaysOnTop, trayOnMinimize: w.trayOnMinimize, partialOptIn: w.partialOptIn ?? false, autoDns: w.autoDns ?? true, accountsFile: w.accountsFile ?? null });
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async request(action) {
      try {
        set({ notice: null });
        if (action.kind === "toggleFleet") {
          // one click: turning off never needs a preview; turning on only stops to show problems
          if (action.on) {
            const result = await api.dryRun(action);
            if (!result.ok || result.issues.length > 0) {
              set({ modal: { action, result, stage: "preview" }, error: null });
              return;
            }
          }
          await api.apply(action);
          set({ lastApplied: action, error: null, notice: action.on ? "Đã bật đội tài khoản." : "Đã tắt đội tài khoản." });
          await get().load();
          return;
        }
        const result = await api.dryRun(action);
        set({ modal: { action, result, stage: "preview" }, error: null });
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
