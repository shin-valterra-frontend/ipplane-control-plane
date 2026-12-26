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

  it("an answer that was asked for earlier never replaces a newer one", async () => {
    await ctx.store.getState().load();
    const base = ctx.store.getState().snapshot!;
    const answers: ((light: "green" | "checking") => void)[] = [];
    ctx.api.getSnapshot = () => new Promise((done) => { answers.push((light) => done({ ...base, light })); });
    const slow = ctx.store.getState().load(); // read just before the engine died
    const fresh = ctx.store.getState().load(); // asked for by the "engine changed" event
    answers[1]!("checking");
    await fresh;
    answers[0]!("green");
    await slow;
    expect(ctx.store.getState().snapshot!.light).toBe("checking");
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
    await ctx.store.getState().request({ kind: "syncPreset" });
    ctx.store.getState().cancel();
    expect(ctx.store.getState().modal).toBeNull();
    expect(ctx.api.applied).toEqual([]);
  });

  it("turning the fleet off or on is one click and ON never opens a modal", async () => {
    await ctx.store.getState().load();
    await ctx.store.getState().request({ kind: "toggleFleet", on: false });
    expect(ctx.store.getState().modal).toBeNull();
    expect(ctx.api.applied).toHaveLength(1);
    expect(ctx.store.getState().notice).toMatch(/tắt/);
    await ctx.store.getState().request({ kind: "toggleFleet", on: true });
    expect(ctx.store.getState().modal).toBeNull();
    expect(ctx.api.autoOnCalls).toBe(1); // the backend prepares proxies, WFP and local ports
    expect(ctx.store.getState().starting).toBeNull();
    expect(ctx.store.getState().notice).toMatch(/Đã bật/);
    expect(ctx.store.getState().snapshot!.fleetOn).toBe(true);
  });

  it("when ON cannot start, the reason is an inline line, never a modal or a dry-run", async () => {
    ctx.api.forceIssues = ["acc_uk_01: host là tên miền"];
    await ctx.store.getState().load();
    await ctx.store.getState().request({ kind: "toggleFleet", on: true });
    const st = ctx.store.getState();
    expect(st.modal).toBeNull();
    expect(st.autoError).toMatch(/Subscription URL/);
    expect(ctx.api.applied).toEqual([]);
    await ctx.store.getState().request({ kind: "toggleFleet", on: false });
    expect(ctx.api.applied).toHaveLength(1);
    expect(ctx.store.getState().autoError).toBeNull();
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

  it("compact mode switches the window and keeps everything running", async () => {
    await ctx.store.getState().load();
    expect(ctx.store.getState().viewMode).toBe("full");
    await ctx.store.getState().setViewMode("compact_14");
    expect(ctx.store.getState().viewMode).toBe("compact_14");
    expect(ctx.api.windowCalls).toContain("setViewMode:compact_14");
    expect(ctx.store.getState().snapshot).not.toBeNull();
    await ctx.store.getState().setViewMode("full");
    expect(ctx.store.getState().viewMode).toBe("full");
  });

  it("restores the remembered view mode and pin on start", async () => {
    ctx.api.window = { x: 10, y: 20, viewMode: "compact_14", alwaysOnTop: true, trayOnMinimize: false, accountsFile: null, partialOptIn: false, autoDns: true };
    await ctx.store.getState().loadWindowState();
    expect(ctx.store.getState().viewMode).toBe("compact_14");
    expect(ctx.store.getState().alwaysOnTop).toBe(true);
  });

  it("tray preference is saved through the window layer and mirrored in state", async () => {
    await ctx.store.getState().setTrayOnMinimize(true);
    expect(ctx.api.windowCalls).toContain("setTrayOnMinimize:true");
    expect(ctx.store.getState().trayOnMinimize).toBe(true);
    ctx.api.window = { x: null, y: null, viewMode: "full", alwaysOnTop: false, trayOnMinimize: false, accountsFile: null, partialOptIn: false, autoDns: true };
    await ctx.store.getState().loadWindowState();
    expect(ctx.store.getState().trayOnMinimize).toBe(false);
  });

  it("the chosen accounts file is sent to the backend and mirrored in state", async () => {
    await ctx.store.getState().setAccountsFile('  "D:\\lab\\100.yaml" ');
    expect(ctx.api.windowCalls).toContain('setAccountsFile:  "D:\\lab\\100.yaml" ');
    await ctx.store.getState().setAccountsFile("");
    expect(ctx.store.getState().accountsFile).toBeNull();
  });

  it("minimize and pin go to the window layer", async () => {
    await ctx.store.getState().minimize();
    await ctx.store.getState().setAlwaysOnTop(true);
    expect(ctx.api.windowCalls).toEqual(["minimize", "setAlwaysOnTop:true"]);
    expect(ctx.store.getState().alwaysOnTop).toBe(true);
  });

  it("backend errors are surfaced, not thrown", async () => {
    ctx.api.failNext = "mất kết nối";
    await ctx.store.getState().load();
    expect(ctx.store.getState().error).toContain("mất kết nối");
    expect(ctx.store.getState().snapshot).toBeNull();
  });

  it("a failed read clears the old green instead of keeping it", async () => {
    await ctx.store.getState().load();
    expect(ctx.store.getState().snapshot!.light).toBe("green");
    ctx.api.failNext = "engine mất";
    await ctx.store.getState().load();
    const s = ctx.store.getState().snapshot!;
    expect(s.light).toBe("red");
    expect(s.fleetOn).toBe(true); // the switch must still be able to send OFF
    expect([s.online, s.systemHealthPct, s.muse.healthy]).toEqual([0, 0, 0]);
    expect(s.social.networks.every((n) => n.healthy === 0)).toBe(true);
    expect(s.social.matrix).not.toContain("ok");
    expect(s.badges.wfpActive || s.killSwitch.armed).toBe(false);
    await ctx.store.getState().load();
    expect(ctx.store.getState().snapshot!.light).toBe("green"); // recovers by itself
  });

  describe("account editor", () => {
    const acc = () => ctx.store.getState().snapshot!.accountList.find((a) => a.id === "fb_003")!;

    it("opens, previews (no write), applies and can be undone in one touch", async () => {
      await ctx.store.getState().load();
      ctx.store.getState().openEditor(acc());
      await ctx.store.getState().previewEdit({ proxyUrl: "socks5://198.51.100.7:1080", region: "CA" });
      const ed = ctx.store.getState().editor!;
      expect(ed.stage).toBe("preview");
      expect(ed.preview!.ok).toBe(true);
      expect(ctx.api.edits).toEqual([]);
      await ctx.store.getState().applyEdit();
      expect(ctx.store.getState().editor!.stage).toBe("applied");
      expect(ctx.api.edits).toHaveLength(1);
      await ctx.store.getState().undoEdit();
      expect(ctx.api.undone).toBe(1);
      expect(ctx.store.getState().editor).toBeNull();
    });

    it("an island account needs the separate confirmation before it can be previewed", async () => {
      await ctx.store.getState().load();
      const island = ctx.store.getState().snapshot!.accountList.find((a) => a.locked)!;
      ctx.store.getState().openEditor(island);
      await ctx.store.getState().previewEdit({ proxyUrl: "socks5://198.51.100.9:1080" });
      expect(ctx.store.getState().editor!.stage).toBe("form");
      expect(ctx.store.getState().editor!.needsConfirm).toBe(true);
      await ctx.store.getState().previewEdit({ proxyUrl: "socks5://198.51.100.9:1080", confirmLocked: true });
      expect(ctx.store.getState().editor!.stage).toBe("preview");
    });

    it("a blocking preview cannot be applied", async () => {
      await ctx.store.getState().load();
      ctx.api.blockEdits = ["lane trùng với ig_001"];
      ctx.store.getState().openEditor(acc());
      await ctx.store.getState().previewEdit({ proxyUrl: "socks5://203.0.113.10:1080" });
      await ctx.store.getState().applyEdit();
      expect(ctx.api.edits).toEqual([]);
      expect(ctx.store.getState().editor!.stage).toBe("preview");
    });

    it("probe stores the real country next to the declared one", async () => {
      await ctx.store.getState().load();
      await ctx.store.getState().probe("fb_003");
      const a = acc();
      expect(a.source).toBe("probe");
      expect(a.detected).toBe("CA");
    });
  });
});
