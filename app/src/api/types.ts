/** Data contracts between the UI and the backend (mock or Tauri). */

export type DotState = "ok" | "warn";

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
}

export interface FleetSnapshot {
  fleetOn: boolean;
  activeSessions: number;
  online: number;
  quarantined: number;
  /** Median TCP-connect time to the proxies; null when not measurable. */
  pingMs: number | null;
  accountList: AccountDetail[];
  rulesApplied: number;
  rulesTotal: number;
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
}
