import type {
  AdvancedView, AutoOnResult, AccountDetail, DotState, EditPayload, EditPreview, MatchPreview, PoolEntry, PoolOptions, PoolPreview, PoolRequest, PoolsView, ProbeOutcome, ViewMode, WindowState, DryRunResult, FleetApi, FleetSnapshot, PendingAction, RuleDiffLine,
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
    // a few honest-looking cases: mostly match, one mismatch, one unknown
    detected: group === "fb" && i === 2 ? "US" : group === "ig" && i === 5 ? null : REGIONS[i % REGIONS.length]!,
    verdict: group === "fb" && i === 2 ? "mismatch" : group === "ig" && i === 5 ? "unknown" : "match",
    source: "db",
    asn: null,
    proof: i >= n - dead ? "unknown" : "passed",
  }));
}

function initialSnapshot(): FleetSnapshot {
  const matrix: DotState[] = Array.from({ length: 96 }, (_, i) =>
    i === 17 || i === 53 || i === 54 || i === 90 ? "warn" : "ok");
  return {
    geoDb: "loaded",
    fleetOn: true,
    light: "green",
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
    killSwitch: { armed: true, blockAccountTraffic: false, hardPermit: false, mediaUdp: 9000, mediaTcp: 1935, ipv6Bypass: true },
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
  windowCalls: string[] = [];
  window: WindowState = { x: null, y: null, viewMode: "full", alwaysOnTop: false, trayOnMinimize: false, accountsFile: null, partialOptIn: false, autoDns: true };
  edits: EditPayload[] = [];
  undone = 0;
  /** Test hook: make every edit preview report these blocking reasons. */
  blockEdits: string[] = [];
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

  async getWindowState(): Promise<WindowState> { return { ...this.window }; }
  async setViewMode(mode: ViewMode): Promise<void> { this.windowCalls.push(`setViewMode:${mode}`); this.window.viewMode = mode; }
  async setAlwaysOnTop(on: boolean): Promise<void> { this.windowCalls.push(`setAlwaysOnTop:${on}`); this.window.alwaysOnTop = on; }
  poolCalls: string[] = [];
  async poolOptions(): Promise<PoolOptions> {
    return { countries: ["CA", "GB", "JP", "KR", "SG", "US"], subdivisions: { US: ["US-CA", "US-NY"], CA: ["CA-ON"], SG: ["SG-01"] }, presets: ["us", "gb"] };
  }
  async poolPreview(req: PoolRequest): Promise<PoolPreview> {
    this.poolCalls.push(`preview:${JSON.stringify(req)}`);
    const bad = "poolId" in req && (req.proxies ?? []).some((p) => /\.example/.test(p.proxy) && !p.resolvedIp);
    return {
      file: "C:\\ProgramData\\IppLane\\docs\\accounts.yaml",
      added: "poolId" in req ? [req.poolId] : ["us-ca-losangeles"], kept: [], totalAfter: 3, blocked: !!bad,
      issues: bad ? [{ poolId: "poolId" in req ? req.poolId : "", severity: "block", message: "host là tên miền, thiếu resolved_ip hợp lệ" }] : [],
    };
  }
  async poolApply(req: PoolRequest): Promise<{ backup: string }> {
    this.poolCalls.push(`apply:${JSON.stringify(req)}`);
    return { backup: "accounts.backups\\accounts-1.yaml" };
  }
  async getPools(): Promise<PoolsView> {
    return {
      banner: "missing", pools: 2,
      tree: [{ country: "US", subdivisions: [{ subdivision: "US-CA", cities: [{ city: "Los Angeles", pools: 2, proxies: 4 }] }] }],
      issues: [
        { poolId: "us-ca-la", severity: "block", message: "proxy http://h.example:8080: host là tên miền, thiếu resolved_ip hợp lệ" },
        { poolId: "us-ca-la", severity: "warn", message: "khai US-CA nhưng GeoIP thấy US-NY" },
      ],
    };
  }
  async setPartialOptIn(on: boolean): Promise<void> { this.windowCalls.push(`setPartialOptIn:${on}`); this.window.partialOptIn = on; this.partialOn = on; }
  partialOn = false;
  toastCb: ((m: string) => void) | null = null;
  async onToast(cb: (m: string) => void): Promise<() => void> { this.toastCb = cb; return () => { this.toastCb = null; }; }
  changedCb: (() => void) | null = null;
  async onChanged(cb: () => void): Promise<() => void> { this.changedCb = cb; return () => { this.changedCb = null; }; }
  autoOnCalls = 0;
  subscription = "";
  labOn = false;
  progressCb: ((m: string) => void) | null = null;
  async onProgress(cb: (m: string) => void): Promise<() => void> { this.progressCb = cb; return () => { this.progressCb = null; }; }
  async autoOn(): Promise<AutoOnResult> {
    this.autoOnCalls += 1;
    this.progressCb?.("Đang chuẩn bị proxy…");
    if (this.forceIssues.length > 0) {
      return { ok: false, message: "Chưa có tài khoản nào có proxy sống: nhập Subscription URL ở Nâng cao.", notes: [] };
    }
    this.snap.fleetOn = true;
    this.snap.light = "green";
    return { ok: true, running: 100, excluded: 0, assigned: 0, unmatched: 0, notes: [] };
  }
  async getAdvanced(): Promise<AdvancedView> {
    return { subscriptions: this.subscription ? ["https://feed.example/…"] : [], hasSubscription: !!this.subscription, lab: this.labOn, attribution: "IP geolocation by DB-IP.com (CC BY 4.0)" };
  }
  async setSubscription(url: string): Promise<void> { this.windowCalls.push(`setSubscription:${url ? "set" : "clear"}`); this.subscription = url; }
  async setLab(on: boolean): Promise<void> { this.windowCalls.push(`setLab:${on}`); this.labOn = on; this.window.lab = on; }
  async setAutoDns(on: boolean): Promise<void> { this.windowCalls.push(`setAutoDns:${on}`); this.window.autoDns = on; }
  matchCalls: string[] = [];
  async poolMatchPreview(): Promise<MatchPreview> {
    this.matchCalls.push("preview");
    return { proxies: 3, alive: 2, file: "C:\\ProgramData\\IppLane\\docs\\accounts.yaml", lines: [
      { account: "acc_us_02", region: "US", action: "assign", detail: "http://203.0.113.10:80" },
      { account: "acc_ca_02", region: "CA", action: "none", detail: "không có proxy CA còn sống và chưa dùng" },
      { account: "acc_uk_01", region: "UK", action: "skip", detail: "khóa vùng (F4): không bao giờ tự đổi" },
    ] };
  }
  async poolMatchApply(rematch: boolean): Promise<{ changed: string[]; backup: string }> {
    this.matchCalls.push(`apply:${rematch}`);
    return { changed: ["acc_us_02"], backup: "accounts.yaml.1.bak" };
  }
  async poolMatchRollback(): Promise<void> { this.matchCalls.push("rollback"); }
  async fitHeight(h: number): Promise<void> { this.windowCalls.push(`fitHeight:${h}`); }
  async setAccountsFile(path: string): Promise<void> { this.windowCalls.push(`setAccountsFile:${path}`); this.window.accountsFile = path.trim() || null; }
  async setTrayOnMinimize(on: boolean): Promise<void> { this.windowCalls.push(`setTrayOnMinimize:${on}`); this.window.trayOnMinimize = on; }
  async minimizeWindow(): Promise<void> { this.windowCalls.push("minimize"); }
  async closeWindow(): Promise<void> { this.windowCalls.push("close"); }

  async probeAccount(id: string): Promise<ProbeOutcome> {
    const a = this.snap.accountList.find((x) => x.id === id);
    if (!a) throw new Error("không có tài khoản này");
    const country = a.region === "UK" ? "UK" : a.region === "US" && a.verdict === "mismatch" ? "CA" : a.region;
    a.detected = country; a.source = "probe"; a.asn = "AS64500 Mock ISP";
    a.verdict = country === a.region ? "match" : "mismatch";
    return {
      country, exitIp: "198.51.100.7", asn: a.asn, declared: a.region,
      verdict: country === a.region ? { kind: "match" } : { kind: "mismatch", declared: a.region, detected: country, label: `[Khai: ${a.region} | Thực: ${country}]` },
    };
  }

  async getPool(): Promise<PoolEntry[]> {
    return [
      { name: "CA-resi-1", display: "socks5://***@198.51.100.7:1080", region: "CA" },
      { name: "US-dc-2", display: "socks5://203.0.113.55:1080", region: "US" },
    ];
  }

  async editPreview(req: EditPayload): Promise<EditPreview> {
    const a = this.snap.accountList.find((x) => x.id === req.id);
    if (!a) return { ok: false, error: "không có tài khoản này", diff: [], blocking: [], warnings: [], newLane: null, detected: null, verdict: { kind: "unknown" }, locked: false };
    if (a.locked && !req.confirmLocked) {
      return { ok: false, needsConfirm: true, error: "tài khoản khóa vùng (đảo F4): cần xác nhận riêng", diff: [], blocking: [], warnings: [], newLane: null, detected: null, verdict: { kind: "unknown" }, locked: true };
    }
    const region = req.region ?? a.region;
    const detected = req.proxyUrl?.includes("198.51.100") ? "CA" : region;
    const verdict = detected === region ? { kind: "match" as const } : { kind: "mismatch" as const, declared: region, detected, label: `[Khai: ${region} | Thực: ${detected}]` };
    return {
      ok: this.blockEdits.length === 0,
      diff: [
        { op: "remove", rule: `- {id: ${a.id}, region: ${a.region}, proxy_url: "socks5://***@${a.endpoint}"}` },
        { op: "add", rule: `+ {id: ${a.id}, region: ${region}, proxy_url: "${req.proxyUrl ?? "(giữ nguyên)"}"}` },
      ],
      blocking: [...this.blockEdits],
      warnings: verdict.kind === "mismatch" ? [`GeoIP lệch quốc gia ${verdict.label}`] : [],
      newLane: "198.51.100.7:1080", detected, verdict, locked: a.locked,
    };
  }

  async editApply(req: EditPayload): Promise<{ id: string; reloaded: boolean }> {
    this.edits.push(req);
    const a = this.snap.accountList.find((x) => x.id === req.id);
    if (a && req.region) a.region = req.region;
    return { id: req.id, reloaded: true };
  }

  async editUndo(): Promise<{ id: string; reloaded: boolean }> {
    this.undone += 1;
    return { id: this.edits.at(-1)?.id ?? "", reloaded: true };
  }

  async diagnostics(): Promise<string> {
    return "verify: OK · rules 188/188 · F1–F4 pass";
  }

  private mutate(a: PendingAction, undo: boolean) {
    const s = this.snap;
    switch (a.kind) {
      case "toggleFleet": s.fleetOn = undo ? !a.on : a.on; s.light = s.fleetOn ? "green" : "off"; break;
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
