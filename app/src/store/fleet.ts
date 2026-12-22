import { createStore } from "zustand/vanilla";
import { useStore } from "zustand";
import type { DryRunResult, FleetApi, FleetSnapshot, PendingAction } from "../api/types";

export interface ModalState {
  action: PendingAction;
  result: DryRunResult;
  stage: "preview" | "applied";
}

export interface FleetState {
  snapshot: FleetSnapshot | null;
  error: string | null;
  modal: ModalState | null;
  lastApplied: PendingAction | null;
  mini: boolean;
  load(): Promise<void>;
  request(a: PendingAction): Promise<void>;
  confirm(): Promise<void>;
  cancel(): void;
  rollbackLast(): Promise<void>;
  setMini(v: boolean): void;
}

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function createFleetStore(api: FleetApi) {
  return createStore<FleetState>((set, get) => ({
    snapshot: null,
    error: null,
    modal: null,
    lastApplied: null,
    mini: false,

    async load() {
      try {
        set({ snapshot: await api.getSnapshot(), error: null });
      } catch (e) {
        set({ error: msg(e) });
      }
    },

    async request(action) {
      try {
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

    setMini(v) {
      set({ mini: v });
    },
  }));
}

export type FleetStore = ReturnType<typeof createFleetStore>;
export function useFleet<T>(store: FleetStore, sel: (s: FleetState) => T): T {
  return useStore(store, sel);
}
