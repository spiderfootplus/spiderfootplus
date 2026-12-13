// Response shapes, from the schemas in crates/spiderfootplus-api/static/openapi.yaml.

export type ScanStatus =
  | "CREATED"
  | "RUNNING"
  | "PAUSED"
  | "STOPPING"
  | "FINISHED"
  | "ABORTED"
  | "FAILED";
export type UseCase = "passive" | "footprint" | "investigate" | "all";
export type AlertOn = "any" | "findings" | "critical" | "high" | "medium" | "low";

export interface ModuleMeta {
  name: string;
  summary: string;
  categories: string[];
  use_cases: ("Passive" | "Footprint" | "Investigate")[];
  flags: string[];
  watched: string[];
  produced: string[];
  options: { key: string; default: string; description: string }[];
  source: string | null;
}

export interface ModuleStat {
  module: string;
  /** Events handled. */
  handled: number;
  /** Handlers that failed. */
  errors: number;
  /** Time spent in handlers, summed over concurrent handlers. */
  busy_ms: number;
  /** The slowest single handler. */
  slowest_ms: number;
}

export interface EventType {
  name: string;
  description: string;
  raw: boolean;
  kind: "ENTITY" | "SUBENTITY" | "DESCRIPTOR" | "DATA" | "INTERNAL";
}

export interface NewScan {
  target: string;
  name?: string;
  /** Explicit module list; dependencies are not added. */
  modules?: string[];
  use_case?: UseCase;
  /**
   * Module options for this scan only: `{ port_scan: { ports: "80,443" } }`.
   * API keys are not accepted here.
   */
  options?: Record<string, Record<string, string>>;
}

export interface Scan {
  id: string;
  name: string;
  target: string;
  target_kind: string;
  status: ScanStatus;
  modules: string[];
  created: string;
  started: string | null;
  ended: string | null;
  event_count: number;
}

export interface ScanStarted {
  id: string;
  status: ScanStatus;
}

export interface Event {
  id: string;
  scan_id: string;
  event_type: string;
  data: string;
  module: string;
  source_id: string | null;
  confidence: number;
  visibility: number;
  risk: number;
  generated: string;
  hash: string;
  on_target: boolean;
  /** Marked by a person as not true of the target; absent when false. */
  false_positive?: boolean;
}

export interface Correlation {
  id: string;
  scan_id: string;
  rule_id: string;
  rule_name: string;
  risk: string;
  title: string;
  event_ids: string[];
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  risk: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
}

/** A module that takes an API key. The key itself is never returned. */
export interface KeyStatus {
  module: string;
  summary: string;
  source: string | null;
  set: boolean;
  /** store: the encrypted key store; config: the config file or an environment variable. */
  from: "store" | "config" | null;
  /** Last four characters, e.g. ••••abcd (key-store keys only). */
  hint: string | null;
}

export interface Grade {
  grade: "A" | "B" | "C" | "D" | "F";
  score: number;
  findings: number;
  by_risk: Record<string, number>;
}

export interface Delta {
  label: string;
  event_type: string;
  added: string[];
  removed: string[];
}

export interface Diff {
  old_target: string;
  new_target: string;
  old_id: string;
  new_id: string;
  deltas: Delta[];
  findings_new: string[];
  findings_gone: string[];
}

export interface Monitor {
  id: string;
  target: string;
  name: string;
  use_case: UseCase;
  modules: string[];
  every_secs: number;
  webhook: string | null;
  has_secret: boolean;
  alert_on: AlertOn;
  enabled: boolean;
  running: boolean;
  created: string;
  next_run: string;
  last_run: string | null;
  last_scan: string | null;
  last_summary: string | null;
  last_error: string | null;
}

/** Fields to set; on create, target is required. An empty webhook or webhook_secret clears it. */
export interface MonitorSpec {
  target?: string;
  name?: string;
  use_case?: UseCase;
  modules?: string[];
  every_secs?: number;
  webhook?: string;
  webhook_secret?: string;
  alert_on?: AlertOn;
  enabled?: boolean;
}

export interface LogLine {
  scan_id: string;
  at: string;
  module: string;
  level: string;
  message: string;
}

export interface TypeCount {
  type: string;
  count: number;
}

export interface PushResult {
  id: string;
  url: string;
  replaced: boolean;
  removed_oldest: number;
}

/** How a target string is read (GET /api/targets/classify). */
export interface Classified {
  kind: string;
  value: string;
  /** The form that reads back as the same target, e.g. `username:jsmith`. */
  spec: string;
  event_type: string;
}

export interface HealthState {
  running: boolean;
  /** Same shape as `spiderfootplus health --json`, or null before the first check. */
  report: Record<string, unknown> | null;
  /** When the report was made (kept across restarts). */
  checked_at: string | null;
}

export interface MonitorRun {
  monitor_id: string;
  scan_id: string | null;
  started: string;
  ended: string | null;
  /** finished, aborted or failed; `error` when the scan could not start. */
  status: string;
  summary: string | null;
  /** Whether an alert was delivered. */
  alerted: boolean;
  error: string | null;
}

/**
 * What a named token may do: look (`read_only`), also start, pause, stop and
 * delete scans and mark false positives (`operator`), or everything but
 * managing tokens (`full`).
 */
export type TokenRole = "read_only" | "operator" | "full";

/** A named API token. Its value is never listed, only its first characters. */
export interface ApiToken {
  id: string;
  name: string;
  prefix: string;
  /** What the token may do. A server older than roles does not send it. */
  role?: TokenRole;
  /** Read-only tokens can look at scans but not start, change or delete anything. */
  read_only: boolean;
  created: string;
  last_used: string | null;
}

export interface NewApiToken extends ApiToken {
  /** The token itself; it is in this answer only. */
  token: string;
}

export interface ServerInfo {
  version: string;
  uptime_secs: number;
  url: string | null;
  /** `token`, or `off` when the server runs with --no-auth. */
  auth: "token" | "off";
  /**
   * Who is asking: `admin` (the server's own token), `full`, `operator` or
   * `read_only` (a named token), or `open` (--no-auth).
   */
  caller: "admin" | "full" | "operator" | "read_only" | "open";
  tokens: { total: number; read_only: number; operator?: number };
  database: string;
  /** Any password in it is replaced by `***`. */
  proxy: string | null;
  modules: number;
  keyed_modules: number;
  keys_set: number;
  scans: number;
  monitors: { total: number; enabled: number };
  health_checked: string | null;
}

export interface CloudState {
  connected: boolean;
  url: string;
}
