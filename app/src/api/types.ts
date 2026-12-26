/** Data contracts between the UI and the backend (mock or Tauri). */

/** `idle`: in service but not (yet) proven to pass through its proxy. */
export type DotState = "ok" | "warn" | "idle";

/** `green` only while at least one account recently reached the Internet through its proxy. */
export type Light = "off" | "checking" | "green" | "red";

export type SocialId = "ig" | "yt" | "x" | "tt" | "fb";

export interface SocialNetwork {
  id: SocialId;
  /** Short chip text: IG, YT, X, TT, FB. */
  code: string;
  name: string;
  accounts: number;
  healthy: number;
  quarantined: number;
}

export interface AccountDetail {
  id: string;
  group: string;
  /** Two-letter region code: US, UK, CA, SG, JP, KR. */
  region: string;
  /** host:port of the proxy, credentials already removed by the backend. */
  endpoint: string;
  ip: string | null;
  /** Backend session state: Active, Failover, Quarantined, Stopped, ... */
  state: string;
  blocked: boolean;
  locked: boolean;
  /** Country the offline GeoIP database (or a probe) reports for the proxy IP. */
  detected: string | null;
  verdict: "match" | "mismatch" | "unknown";
  source: "db" | "probe";
  asn: string | null;
  /** `active`, `excluded` (left out of the run) or `sample` (template, not counted). */
  planState?: "active" | "excluded" | "sample";
  excludeReason?: string | null;
  /** Did traffic recently pass through this proxy? */
  proof?: "passed" | "failed" | "unknown";
}

export type GeoDbStatus = "loaded" | "missing" | "broken";

export interface FleetSnapshot {
  geoDb: GeoDbStatus;
  /** Position of the switch (what the operator asked for), not a health signal. */
  fleetOn: boolean;
  light: Light;
  /** Why the engine is down or restarting. */
  engineNote?: string | null;
  /** Browsers kept from sending UDP/IPv6 around their local port; absent while the engine is off. */
  leakGuard?: { programs: number; reason?: string } | null;
  activeSessions: number;
  /** Accounts proven to pass through their proxy. */
  online: number;
  quarantined: number;
  /** Median TCP-connect time to the proxies; null when not measurable. */
  pingMs: number | null;
  accountList: AccountDetail[];
  rulesApplied: number;
  rulesTotal: number;
  /** Accounts left out of the run; shown as a yellow banner while non-zero. */
  partial?: { excluded: number; sample: number; optIn: boolean };
  badges: {
    /** Enforcement backend: WFP (Windows) or PF (macOS). */
    backend?: string;
    f4Island: boolean;
    wfpActive: boolean;
    tailscaleV6: boolean;
    tailscalePrefix: string;
  };
  muse: { healthy: number; total: number; batch: string; batches: string[] };
  social: {
    preset: string;
    /** No measurement source yet: null. */
    throughputPerMin: number | null;
    maxConcurrency: number;
    networks: SocialNetwork[];
    /** 16 x 6 = 96 dots, row-major. */
    matrix: DotState[];
    latencyHistory: number[];
    throughputHistory: number[];
  };
  killSwitch: {
    armed: boolean;
    blockAccountTraffic: boolean;
    /** True only if PERMITs carry FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT (they do not today). */
    hardPermit: boolean;
    mediaUdp: number;
    mediaTcp: number;
    ipv6Bypass: boolean;
  };
  systemHealthPct: number;
}

export type PendingAction =
  | { kind: "syncPreset" }
  | { kind: "toggleFleet"; on: boolean }
  | { kind: "setBlock"; on: boolean }
  | { kind: "wfpCleanup" }
  | { kind: "retryQuarantine"; network: SocialId };

export type DiffOp = "add" | "remove" | "keep";

export interface RuleDiffLine {
  op: DiffOp;
  rule: string;
}

export interface DryRunResult {
  ok: boolean;
  lines: RuleDiffLine[];
  /** Blocking problems; when non-empty, applying is refused. */
  issues: string[];
  /** Safety rails that were checked (shown to the operator). */
  rails: string[];
  /** Non-blocking findings, e.g. GEO-MISMATCH lines. */
  warnings?: string[];
}

export type ViewMode = "full" | "compact_14";

/** Outcome of the one-switch ON (v0.1.4): never a dialog, only an inline line. */
export interface AutoOnResult {
  ok: boolean;
  /** Inline reason when ok = false. */
  message?: string;
  running?: number;
  excluded?: number;
  assigned?: number;
  unmatched?: number;
  notes: string[];
}

/** "Nâng cao": the paid subscription (shown masked), lab mode and the GeoIP attribution. */
export interface AdvancedView {
  subscriptions: string[];
  hasSubscription: boolean;
  lab: boolean;
  attribution: string;
}

export interface WindowState {
  x: number | null;
  y: number | null;
  viewMode: ViewMode;
  alwaysOnTop: boolean;
  trayOnMinimize: boolean;
  accountsFile: string | null;
  /** Opt-in: turning ON runs only the safe accounts. */
  partialOptIn: boolean;
  /** Resolve proxy host names through the logged DNS cache. */
  autoDns: boolean;
  /** Lab mode: sample accounts run with public proxies (warning banner). */
  lab?: boolean;
}

export interface EditPayload {
  id: string;
  /** New proxy URL (never prefilled: the UI does not know the stored credentials). */
  proxyUrl?: string;
  /** Region code: US, UK, CA, SG, KR, JP. */
  region?: string;
  /** Pick a saved proxy from docs/proxy-pool.yaml instead of typing one. */
  poolName?: string;
  /** Explicit IP of a host-name proxy (written to accounts.yaml; never resolved implicitly). */
  resolvedIp?: string;
  /** Separate confirmation required for locked_region (F4 island) accounts. */
  confirmLocked?: boolean;
}

export type GeoVerdictView =
  | { kind: "match" }
  | { kind: "unknown" }
  | { kind: "mismatch"; declared: string; detected: string; label: string };

export interface EditPreview {
  ok: boolean;
  needsConfirm?: boolean;
  error?: string;
  diff: RuleDiffLine[];
  blocking: string[];
  warnings: string[];
  newLane: string | null;
  detected: string | null;
  verdict: GeoVerdictView;
  locked: boolean;
}

export interface PoolEntry {
  name: string;
  /** Credentials already hidden. */
  display: string;
  region: string | null;
}

export interface ProbeOutcome {
  country: string;
  exitIp: string;
  asn: string | null;
  declared: string;
  verdict: GeoVerdictView;
}

export interface PoolsView {
  /** `missing`, `loaded (Country)`, `loaded (Country+City)` or `broken`. */
  banner: string;
  pools: number;
  tree: { country: string; subdivisions: { subdivision: string; cities: { city: string; pools: number; proxies: number }[] }[] }[];
  /** `block` stops use of the pool; `warn` is advisory (GeoIP missing or mismatching). */
  issues: { poolId: string; severity: "block" | "warn"; message: string }[];
}

export interface MatchLine { account: string; region: string; action: "assign" | "keep" | "skip" | "none" | "confirm"; detail: string }
export interface MatchPreview { proxies: number; alive: number; lines: MatchLine[]; file: string }

export interface PoolOptions {
  countries: string[];
  /** Subdivisions known offline, by country (a country without an entry is typed by hand). */
  subdivisions: Record<string, string[]>;
  presets: string[];
}

export type PoolRequest =
  | { preset: string }
  | {
      poolId: string; country: string; subdivision?: string; city?: string; asn?: number;
      cidrs?: string[]; proxies?: { proxy: string; resolvedIp?: string }[];
    };

export interface PoolPreview {
  file: string;
  added: string[];
  kept: string[];
  totalAfter: number;
  blocked: boolean;
  issues: { poolId: string; severity: "block" | "warn"; message: string }[];
}

/** What the UI needs from a backend. `MockApi` and `TauriApi` implement it. */
export interface FleetApi {
  getSnapshot(): Promise<FleetSnapshot>;
  dryRun(action: PendingAction): Promise<DryRunResult>;
  apply(action: PendingAction): Promise<void>;
  /** One-touch rollback of the most recent applied action. */
  rollback(action: PendingAction): Promise<void>;
  /** Run validation (verify) and return its report text. */
  diagnostics(): Promise<string>;
  getWindowState(): Promise<WindowState>;
  setViewMode(mode: ViewMode): Promise<void>;
  setAlwaysOnTop(on: boolean): Promise<void>;
  /** Make the `-` button hide to the system tray instead of the taskbar (saved). */
  setTrayOnMinimize(on: boolean): Promise<void>;
  /** Pick the accounts file to load ("" = the default docs/accounts.yaml). */
  setAccountsFile(path: string): Promise<void>;
  /** Full mode: resize the window to hug its content (backend clamps the height). */
  fitHeight(height: number): Promise<void>;
  setPartialOptIn(on: boolean): Promise<void>;
  setAutoDns(on: boolean): Promise<void>;
  /** One-switch ON: harvest/match what is missing, then start WFP + local ports. */
  autoOn(): Promise<AutoOnResult>;
  /** Progress lines while `autoOn` runs; returns an unsubscribe. */
  onProgress?(cb: (message: string) => void): Promise<() => void>;
  getAdvanced(): Promise<AdvancedView>;
  /** Save the paid subscription URL ("" clears it). */
  setSubscription(url: string): Promise<void>;
  setLab(on: boolean): Promise<void>;
  /** "Kiểm tra pool": probe the proxy manifest and preview the auto-match (nothing written). */
  poolMatchPreview(): Promise<MatchPreview>;
  poolMatchApply(rematch: boolean): Promise<{ changed: string[]; backup: string }>;
  poolMatchRollback(): Promise<void>;
  /** Backend toast (e.g. "Đã tắt VPN và dọn WFP" before exit); returns an unsubscribe. */
  onToast?(cb: (message: string) => void): Promise<() => void>;
  /** The engine died, came back or isolated an account: the snapshot on screen is out of date. */
  onChanged?(cb: () => void): Promise<() => void>;
  getPools(): Promise<PoolsView>;
  poolOptions(): Promise<PoolOptions>;
  /** Dry-run of adding a pool or syncing a preset: nothing is written. */
  poolPreview(req: PoolRequest): Promise<PoolPreview>;
  /** Writes it (backup + audit line); refused when the preview is blocked. */
  poolApply(req: PoolRequest): Promise<{ backup: string }>;
  minimizeWindow(): Promise<void>;
  closeWindow(): Promise<void>;
  /** Ask the endpoint which country the proxy really exits from, through that proxy only. */
  probeAccount(id: string): Promise<ProbeOutcome>;
  getPool(): Promise<PoolEntry[]>;
  editPreview(req: EditPayload): Promise<EditPreview>;
  editApply(req: EditPayload): Promise<{ id: string; reloaded: boolean }>;
  editUndo(): Promise<{ id: string; reloaded: boolean }>;
}
