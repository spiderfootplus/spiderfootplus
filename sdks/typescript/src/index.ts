// A client for the Spiderfootplus REST API (`spiderfootplus serve`).
// No dependencies: it uses the global fetch (Node 18+, Deno, Bun).
// Every method maps to one route in openapi.yaml, plus helpers the spec cannot
// express: wait, iterEvents and stream.

import type {
  ApiToken,
  Classified,
  CloudState,
  Correlation,
  Diff,
  Event,
  EventType,
  Grade,
  HealthState,
  KeyStatus,
  LogLine,
  ModuleMeta,
  ModuleStat,
  Monitor,
  MonitorRun,
  MonitorSpec,
  NewApiToken,
  TokenRole,
  NewScan,
  PushResult,
  Rule,
  Scan,
  ScanStarted,
  ServerInfo,
  TypeCount,
} from "./types.js";

export type * from "./types.js";

export const DEFAULT_URL = "http://127.0.0.1:5001";
/** Statuses after which a scan no longer changes. */
export const DONE: ReadonlySet<string> = new Set(["FINISHED", "ABORTED", "FAILED"]);

/** The server answered with an error status. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly detail: string,
  ) {
    super(`HTTP ${status}: ${detail}`);
    this.name = "ApiError";
  }
}

export interface ClientOptions {
  /** Default: SPIDERFOOTPLUS_URL, else http://127.0.0.1:5001. */
  url?: string;
  /** The token `spiderfootplus serve` prints. Default: SPIDERFOOTPLUS_API_TOKEN. Omit for --no-auth. */
  token?: string;
  /** Per-request timeout in milliseconds (not applied to stream). Default 30000. */
  timeoutMs?: number;
  /** A fetch implementation, for tests or old runtimes. */
  fetch?: typeof fetch;
}

type Query = Record<string, string | number | undefined>;

const env = (name: string): string | undefined =>
  (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.[name];

const q = encodeURIComponent;

export class Client {
  readonly url: string;
  readonly token?: string;
  readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: ClientOptions = {}) {
    this.url = (opts.url ?? env("SPIDERFOOTPLUS_URL") ?? DEFAULT_URL).replace(/\/+$/, "");
    this.token = opts.token ?? env("SPIDERFOOTPLUS_API_TOKEN");
    this.timeoutMs = opts.timeoutMs ?? 30_000;
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  // -- plumbing -------------------------------------------------------------

  private async open(
    method: string,
    path: string,
    init: { query?: Query; body?: unknown; accept?: string; signal?: AbortSignal } = {},
  ): Promise<Response> {
    let url = this.url + path;
    if (init.query) {
      const params = new URLSearchParams();
      for (const [k, v] of Object.entries(init.query)) if (v !== undefined) params.set(k, String(v));
      const s = params.toString();
      if (s) url += `?${s}`;
    }
    const headers: Record<string, string> = { Accept: init.accept ?? "application/json" };
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    const res = await this.fetchImpl(url, {
      method,
      headers,
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
      signal: init.signal ?? AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      const raw = await res.text();
      let detail = raw || res.statusText;
      try {
        detail = (JSON.parse(raw) as { error?: string }).error ?? detail;
      } catch {
        // not JSON
      }
      throw new ApiError(res.status, detail.trim());
    }
    return res;
  }

  private async call<T>(method: string, path: string, init: { query?: Query; body?: unknown } = {}): Promise<T> {
    const res = await this.open(method, path, init);
    const raw = await res.text();
    if (!raw) return undefined as T;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return raw as T;
    }
  }

  // -- server ---------------------------------------------------------------

  /** Server name and version. */
  version(): Promise<{ name: string; version: string }> {
    return this.call("GET", "/api/version");
  }
  /** The server's OpenAPI document. */
  openapi(): Promise<Record<string, unknown>> {
    return this.call("GET", "/api/openapi.json");
  }
  modules(): Promise<ModuleMeta[]> {
    return this.call("GET", "/api/modules");
  }
  eventTypes(): Promise<EventType[]> {
    return this.call("GET", "/api/event-types");
  }
  /** Bundled correlation rules, to explain a finding. */
  rules(): Promise<Rule[]> {
    return this.call("GET", "/api/rules");
  }

  // -- API keys -------------------------------------------------------------

  /** Modules that take an API key, and whether each has one. Keys are never returned. */
  keys(): Promise<KeyStatus[]> {
    return this.call("GET", "/api/keys");
  }
  /** Store a module's key (encrypted); scans started from now on use it. */
  setKey(module: string, key: string): Promise<KeyStatus> {
    return this.call("PUT", `/api/keys/${q(module)}`, { body: { key } });
  }
  deleteKey(module: string): Promise<void> {
    return this.call("DELETE", `/api/keys/${q(module)}`);
  }

  // -- cloud ----------------------------------------------------------------

  /** Whether the server holds a Spiderfootplus Cloud token, and the site it pushes to. */
  cloud(): Promise<CloudState> {
    return this.call("GET", "/api/cloud");
  }

  // -- monitors -------------------------------------------------------------

  monitors(): Promise<Monitor[]> {
    return this.call("GET", "/api/monitors");
  }
  /** Create a monitor; its first scan starts within 30 seconds. */
  createMonitor(spec: MonitorSpec & { target: string }): Promise<Monitor> {
    return this.call("POST", "/api/monitors", { body: spec });
  }
  monitor(id: string): Promise<Monitor> {
    return this.call("GET", `/api/monitors/${q(id)}`);
  }
  /** Change a monitor (not its target). An empty webhook or webhook_secret clears it. */
  updateMonitor(id: string, spec: Omit<MonitorSpec, "target">): Promise<Monitor> {
    return this.call("PATCH", `/api/monitors/${q(id)}`, { body: spec });
  }
  /** Delete a monitor; its scans are kept. */
  deleteMonitor(id: string): Promise<void> {
    return this.call("DELETE", `/api/monitors/${q(id)}`);
  }
  /** Run a monitor now, outside its schedule. */
  runMonitor(id: string): Promise<void> {
    return this.call("POST", `/api/monitors/${q(id)}/run`);
  }
  /** The monitor's runs (up to the last 100), newest first. */
  monitorRuns(id: string): Promise<MonitorRun[]> {
    return this.call("GET", `/api/monitors/${q(id)}/runs`);
  }
  /** Send a signed sample alert to the monitor's webhook. Rejects with 400 when it has none, 502 when the webhook refuses it. */
  testMonitor(id: string): Promise<{ delivered: boolean }> {
    return this.call("POST", `/api/monitors/${q(id)}/test`);
  }

  // -- data-source health ---------------------------------------------------

  /** The latest data-source health check, and whether one is running. */
  health(): Promise<HealthState> {
    return this.call("GET", "/api/health");
  }
  /** Start a health check of every module's data source (a minute or two). */
  checkHealth(): Promise<void> {
    return this.call("POST", "/api/health");
  }

  // -- server ---------------------------------------------------------------

  /** What the server runs with: version, uptime, database, proxy, modules and keys, scans, monitors, tokens, last health check. */
  server(): Promise<ServerInfo> {
    return this.call("GET", "/api/server");
  }
  /** Named API tokens (never their values). Needs the server's own token. */
  tokens(): Promise<ApiToken[]> {
    return this.call("GET", "/api/tokens");
  }
  /**
   * Make a named token for someone else; the answer holds the token, once.
   * Read-only tokens (the default) can look at scans but not start, change
   * or delete anything; an `operator` can also run scans; `full` can do
   * everything but manage tokens. `true` and `false` still mean read-only
   * and full. Needs the server's own token.
   */
  createToken(name: string, role: TokenRole | boolean = "read_only"): Promise<NewApiToken> {
    const body = typeof role === "boolean" ? { name, read_only: role } : { name, role };
    return this.call("POST", "/api/tokens", { body });
  }
  /** Revoke a named token; it stops working at once. */
  deleteToken(id: string): Promise<void> {
    return this.call("DELETE", `/api/tokens/${q(id)}`);
  }

  // -- scans ----------------------------------------------------------------

  /**
   * How a target would be read (kind, value, spec), without starting a scan.
   * Usernames and names need the `kind:value` form (`username:jsmith`).
   * Rejects with an ApiError (422) when it is not recognised; the message
   * says how to mark it.
   */
  classify(target: string): Promise<Classified> {
    return this.call("GET", "/api/targets/classify", { query: { q: target } });
  }

  /** Every scan, newest first. */
  /** Scans, newest first: every scan, or one page of them with `limit` (up to 1000) and `offset`. */
  scans(opts: { limit?: number; offset?: number } = {}): Promise<Scan[]> {
    if (opts.limit === undefined) return this.call("GET", "/api/scans");
    return this.call("GET", "/api/scans", { query: { limit: opts.limit, offset: opts.offset ?? 0 } });
  }
  /** Start a scan. use_case: passive, footprint (default), investigate or all. */
  startScan(scan: NewScan): Promise<ScanStarted> {
    return this.call("POST", "/api/scans", { body: scan });
  }
  scan(id: string): Promise<Scan> {
    return this.call("GET", `/api/scans/${q(id)}`);
  }
  /** Delete a finished scan and its data. */
  deleteScan(id: string): Promise<void> {
    return this.call("DELETE", `/api/scans/${q(id)}`);
  }
  /**
   * One page of a scan's events, oldest first (limit up to 5000). `after` is
   * the id of the last event of the previous page and gives the page that
   * follows it (`offset` is then ignored); it needs a server newer than 0.10.
   */
  events(
    id: string,
    opts: { type?: string; limit?: number; offset?: number; after?: string } = {},
  ): Promise<Event[]> {
    return this.call("GET", `/api/scans/${q(id)}/events`, {
      query: { type: opts.type, limit: opts.limit ?? 500, offset: opts.offset ?? 0, after: opts.after },
    });
  }
  /** Every event of a scan, fetched page by page. */
  async *iterEvents(id: string, opts: { type?: string; pageSize?: number } = {}): AsyncGenerator<Event> {
    const limit = opts.pageSize ?? 1000;
    for (let offset = 0; ; ) {
      const page = await this.events(id, { type: opts.type, limit, offset });
      yield* page;
      if (page.length < limit) return;
      offset += page.length;
    }
  }
  /** Per-module work (events handled, errors, time spent), busiest first; live while running. */
  stats(id: string): Promise<ModuleStat[]> {
    return this.call("GET", `/api/scans/${q(id)}/stats`);
  }
  /** Event counts per type. */
  summary(id: string): Promise<TypeCount[]> {
    return this.call("GET", `/api/scans/${q(id)}/summary`);
  }
  /** The scan's findings. */
  correlations(id: string): Promise<Correlation[]> {
    return this.call("GET", `/api/scans/${q(id)}/correlations`);
  }
  /**
   * Mark events (by id) as false positives, or clear the mark with `false`.
   * The findings of a scan that has ended are worked out again without them.
   */
  markFalsePositives(
    id: string,
    events: string[],
    falsePositive = true,
  ): Promise<{ changed: number; findings: number }> {
    return this.call("PUT", `/api/scans/${q(id)}/false-positives`, {
      body: { events, false_positive: falsePositive },
    });
  }
  /** Posture grade (A-F) and score. */
  grade(id: string): Promise<Grade> {
    return this.call("GET", `/api/scans/${q(id)}/grade`);
  }
  /** Upload the scan to the Spiderfootplus Cloud account whose token the server holds. */
  push(id: string): Promise<PushResult> {
    return this.call("POST", `/api/scans/${q(id)}/push`);
  }
  /** What changed since an earlier scan (default: the previous scan of the same target). */
  diff(id: string, against?: string): Promise<Diff> {
    return this.call("GET", `/api/scans/${q(id)}/diff`, { query: { against } });
  }
  /** Every event of the scan as a file: json, csv, gexf, sarif or xlsx. */
  async export(id: string, format = "json"): Promise<Uint8Array> {
    const res = await this.open("GET", `/api/scans/${q(id)}/export`, { query: { format }, accept: "*/*" });
    return new Uint8Array(await res.arrayBuffer());
  }
  /** The last 500 log lines. */
  logs(id: string): Promise<LogLine[]> {
    return this.call("GET", `/api/scans/${q(id)}/logs`);
  }
  /**
   * Events as a running scan finds them; ends when the scan does. Throws
   * ApiError(404) if the scan is not running. Pass a signal to stop early.
   * If the client falls behind, the server says so (a `resync` frame) and the
   * missed events are read back from the stored ones, so each event comes once.
   */
  async *stream(id: string, signal?: AbortSignal): AsyncGenerator<Event> {
    const res = await this.open("GET", `/api/scans/${q(id)}/stream`, {
      accept: "text/event-stream",
      signal: signal ?? new AbortController().signal,
    });
    if (!res.body) return;
    const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
    let buf = "";
    let data: string[] = [];
    let kind = "message";
    const seen = new Set<string>();
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      buf += value;
      let nl: number;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).replace(/\r$/, "");
        buf = buf.slice(nl + 1);
        if (line.startsWith("data:")) {
          const v = line.slice(5);
          data.push(v.startsWith(" ") ? v.slice(1) : v);
        } else if (line.startsWith("event:")) {
          kind = line.slice(6).trim();
        } else if (line === "") {
          if (kind === "resync") {
            for await (const ev of this.iterEvents(id)) {
              if (!seen.has(ev.id)) {
                seen.add(ev.id);
                yield ev;
              }
            }
          } else if (data.length) {
            const ev = JSON.parse(data.join("\n")) as Event;
            if (!seen.has(ev.id)) {
              seen.add(ev.id);
              yield ev;
            }
          }
          data = [];
          kind = "message";
        }
      }
    }
  }
  stop(id: string): Promise<void> {
    return this.call("POST", `/api/scans/${q(id)}/stop`);
  }
  pause(id: string): Promise<void> {
    return this.call("POST", `/api/scans/${q(id)}/pause`);
  }
  resume(id: string): Promise<void> {
    return this.call("POST", `/api/scans/${q(id)}/resume`);
  }

  /**
   * Resolve once the scan is FINISHED, ABORTED or FAILED. Rejects after
   * timeoutMs, if given.
   */
  async wait(id: string, opts: { pollMs?: number; timeoutMs?: number } = {}): Promise<Scan> {
    const poll = opts.pollMs ?? 2000;
    const deadline = opts.timeoutMs === undefined ? Infinity : Date.now() + opts.timeoutMs;
    for (;;) {
      const s = await this.scan(id);
      if (DONE.has(s.status)) return s;
      if (Date.now() >= deadline) throw new Error(`scan ${id} still ${s.status}`);
      await new Promise((r) => setTimeout(r, poll));
    }
  }
}
