import { beforeEach, describe, expect, it } from "vitest";
import { MockApi } from "../api/mock";
import { createFleetStore } from "./fleet";

function make() {
  const api = new MockApi();
  const store = createFleetStore(api);
  return { api, store };
}

describe("fleet store", () => {
  let ctx: ReturnType<typeof make>;
  beforeEach(() => {
    ctx = make();
  });

  it("loads the snapshot", async () => {
    await ctx.store.getState().load();
    const s = ctx.store.getState().snapshot!;
    expect(s.activeSessions).toBe(100);
    expect(s.online + s.quarantined).toBe(100);
    expect(s.social.matrix).toHaveLength(96);
  });

  it("every write goes through a dry-run preview first", async () => {
    await ctx.store.getState().load();
    await ctx.store.getState().request({ kind: "syncPreset" });
    const st = ctx.store.getState();
    expect(st.modal?.stage).toBe("preview");
    expect(st.modal?.result.lines.length).toBeGreaterThan(0);
    expect(ctx.api.applied).toEqual([]); // nothing written yet
  });

  it("confirm applies, then rollback undoes in one touch", async () => {
    await ctx.store.getState().load();
    await ctx.store.getState().request({ kind: "setBlock", on: true });
    await ctx.store.getState().confirm();
    expect(ctx.store.getState().modal?.stage).toBe("applied");
    expect(ctx.store.getState().snapshot!.killSwitch.blockAccountTraffic).toBe(true);
    await ctx.store.getState().rollbackLast();
    expect(ctx.store.getState().snapshot!.killSwitch.blockAccountTraffic).toBe(false);
    expect(ctx.store.getState().lastApplied).toBeNull();
  });

  it("cancel closes the preview without writing", async () => {
    await ctx.store.getState().load();
    await ctx.store.getState().request({ kind: "toggleFleet", on: false });
    ctx.store.getState().cancel();
    expect(ctx.store.getState().modal).toBeNull();
    expect(ctx.api.applied).toEqual([]);
    expect(ctx.store.getState().snapshot!.fleetOn).toBe(true);
  });

  it("refuses to apply when the dry-run reports issues", async () => {
    ctx.api.forceIssues = ["lane trùng"];
    await ctx.store.getState().load();
    await ctx.store.getState().request({ kind: "syncPreset" });
    await ctx.store.getState().confirm();
    expect(ctx.api.applied).toEqual([]);
    expect(ctx.store.getState().modal?.stage).toBe("preview");
  });

  it("quarantine retry shrinks the quarantined count", async () => {
    await ctx.store.getState().load();
    const before = ctx.store.getState().snapshot!.quarantined;
    await ctx.store.getState().request({ kind: "retryQuarantine", network: "fb" });
    await ctx.store.getState().confirm();
    expect(ctx.store.getState().snapshot!.quarantined).toBeLessThan(before);
  });

  it("mini capsule mode toggles", () => {
    expect(ctx.store.getState().mini).toBe(false);
    ctx.store.getState().setMini(true);
    expect(ctx.store.getState().mini).toBe(true);
  });

  it("backend errors are surfaced, not thrown", async () => {
    ctx.api.failNext = "mất kết nối";
    await ctx.store.getState().load();
    expect(ctx.store.getState().error).toContain("mất kết nối");
    expect(ctx.store.getState().snapshot).toBeNull();
  });
});
