import type {
  AccountDetail, DotState, DryRunResult, FleetApi, FleetSnapshot, PendingAction, RuleDiffLine,
} from "./types";

const REGIONS = ["US", "UK", "CA", "SG", "KR", "JP"];

function mockAccounts(group: string, n: number, dead: number): AccountDetail[] {
  return Array.from({ length: n }, (_, i) => ({
    id: `${group}_${String(i + 1).padStart(3, "0")}`,
    group,
    region: REGIONS[i % REGIONS.length]!,
    endpoint: `203.0.113.${(i % 200) + 10}:1080`,
    ip: `203.0.113.${(i % 200) + 10}`,
    state: i >= n - dead ? "Quarantined" : "Active",
    blocked: i >= n - dead,
    locked: i === 0 && group === "muse",
  }));
}

function initialSnapshot(): FleetSnapshot {
  const matrix: DotState[] = Array.from({ length: 96 }, (_, i) =>
    i === 17 || i === 53 || i === 54 || i === 90 ? "warn" : "ok");
  return {
    fleetOn: true,
    activeSessions: 100,
    online: 98,
    quarantined: 2,
    pingMs: 14,
    rulesApplied: 188,
    rulesTotal: 188,
    accountList: [
      ...mockAccounts("muse", 100, 0), ...mockAccounts("ig", 42, 0), ...mockAccounts("yt", 16, 0),
      ...mockAccounts("x", 28, 0), ...mockAccounts("tt", 18, 0), ...mockAccounts("fb", 12, 2),
    ],
    badges: { f4Island: true, wfpActive: true, tailscaleV6: true, tailscalePrefix: "fd7a:115c:a1e0::/48" },
    muse: { healthy: 100, total: 100, batch: "Muse-100-Batch", batches: ["Muse-100-Batch", "Muse-50-Batch", "Muse-25-Canary"] },
    social: {
      preset: "ULTRA-PROMPT-100",
      throughputPerMin: 1240,
      maxConcurrency: 64,
      networks: [
        { id: "ig", code: "IG", name: "Instagram", accounts: 42, healthy: 42, quarantined: 0 },
        { id: "yt", code: "YT", name: "YouTube", accounts: 16, healthy: 16, quarantined: 0 },
        { id: "x", code: "X", name: "X/Twitter", accounts: 28, healthy: 28, quarantined: 0 },
        { id: "tt", code: "TT", name: "TikTok", accounts: 18, healthy: 18, quarantined: 0 },
        { id: "fb", code: "FB", name: "Facebook", accounts: 12, healthy: 10, quarantined: 2 },
      ],
      matrix,
      latencyHistory: [16, 15, 14, 15, 13, 14, 14, 15, 14, 13, 14, 14],
      throughputHistory: [1180, 1210, 1190, 1230, 1250, 1240, 1220, 1260, 1240, 1235, 1245, 1240],
    },
    killSwitch: { armed: true, blockAccountTraffic: false, hardPermit: true, mediaUdp: 9000, mediaTcp: 1935, ipv6Bypass: true },
    systemHealthPct: 100,
  };
}

function describe(a: PendingAction): RuleDiffLine[] {
  switch (a.kind) {
    case "syncPreset":
      return [
        { op: "keep", rule: "PERMIT control  100.64.0.0/10  w15" },
        { op: "keep", rule: "PERMIT media    udp/9000 tcp/1935  w14" },
        { op: "add", rule: "PERMIT account  lane-ig-42   w8" },
        { op: "add", rule: "BLOCK  lane     ULTRA-PROMPT-100  w4" },
      ];
    case "toggleFleet":
      return [{ op: a.on ? "add" : "remove", rule: "PERMIT account  fleet-lanes  w8" }];
    case "setBlock":
      return [{ op: a.on ? "add" : "remove", rule: "BLOCK  account-traffic  w4" }];
    case "wfpCleanup":
      return [{ op: "remove", rule: "ALL IppLane filters (sublayer 6c1b2f0e-…)" }];
    case "retryQuarantine":
      return [{ op: "add", rule: `PERMIT probation  ${a.network}  25%` }];
  }
}

export class MockApi implements FleetApi {
  applied: PendingAction[] = [];
  rolledBack: PendingAction[] = [];
  forceIssues: string[] = [];
  failNext: string | null = null;
  /** Test hook: mutate the snapshot returned by getSnapshot. */
  override: ((s: FleetSnapshot) => void) | null = null;
  private snap = initialSnapshot();

  async getSnapshot(): Promise<FleetSnapshot> {
    if (this.failNext) {
      const m = this.failNext;
      this.failNext = null;
      throw new Error(m);
    }
    const out = structuredClone(this.snap);
    this.override?.(out);
    return out;
  }

  async dryRun(a: PendingAction): Promise<DryRunResult> {
    return {
      ok: this.forceIssues.length === 0,
      lines: describe(a),
      issues: [...this.forceIssues],
      rails: ["BLOCK weight < mọi PERMIT", "Control permit giữ nguyên", "F4: UK island không bị lật"],
    };
  }

  async apply(a: PendingAction): Promise<void> {
    this.applied.push(a);
    this.mutate(a, false);
  }

  async rollback(a: PendingAction): Promise<void> {
    this.rolledBack.push(a);
    this.mutate(a, true);
  }

  async diagnostics(): Promise<string> {
    return "verify: OK · rules 188/188 · F1–F4 pass";
  }

  private mutate(a: PendingAction, undo: boolean) {
    const s = this.snap;
    switch (a.kind) {
      case "toggleFleet": s.fleetOn = undo ? !a.on : a.on; break;
      case "setBlock": s.killSwitch.blockAccountTraffic = undo ? !a.on : a.on; break;
      case "retryQuarantine": {
        const n = s.social.networks.find((x) => x.id === a.network);
        if (n && !undo && n.quarantined > 0) {
          n.quarantined -= 1; n.healthy += 1; s.quarantined -= 1; s.online += 1;
          const acc = s.accountList.find((x) => x.group === n.id && x.state === "Quarantined");
          if (acc) { acc.state = "Active"; acc.blocked = false; }
        } else if (n && undo) {
          n.quarantined += 1; n.healthy -= 1; s.quarantined += 1; s.online -= 1;
        }
        break;
      }
      default: break;
    }
  }
}
