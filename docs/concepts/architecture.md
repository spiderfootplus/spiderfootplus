# Architecture

Spiderfootplus is a Rust workspace of small crates:

| Crate | Responsibility |
| --- | --- |
| `spiderfootplus-core` | Event model and taxonomy, the async scan engine (de-dup, bounded concurrency, stop/pause/resume), storage (SQLite, or PostgreSQL), the SpiderFoot database importer, the HTTP client, the correlation engine, exports, and the provider register. |
| `spiderfootplus-modules` | Native Rust modules. |
| `spiderfootplus-templates` | The template vulnerability scanner — its own YAML format plus an importer for public template sets. |
| `spiderfootplus-api` | REST API (axum) + OpenAPI spec + the embedded web UI. |
| `spiderfootplus-python` | Bridge that runs legacy Python modules unchanged (feature `legacy`). |
| `spiderfootplus` (`crates/spiderfootplus-cli`) | The `spiderfootplus` binary. |

## How a scan runs

1. The target is classified into an event type (a domain becomes `DOMAIN_NAME`, an IP `IP_ADDRESS`, and so on) and seeded onto the bus.
2. Each module declares which event types it **watches** and which it **produces**. The engine delivers every new event to the modules that watch its type.
3. Modules never call each other. They only react to events and emit new ones, so the graph grows until nothing new is produced.
4. Events are de-duplicated before dispatch, so the same fact is never processed twice.
5. When the bus drains, the correlation rules run over the whole graph and raise findings.

## The engine

- **One dispatcher, one worker per module.** The dispatcher de-duplicates each
  new event, hands it to the watching modules' queues and never waits on a
  module, so a slow module cannot hold up the rest. Each worker runs up to
  `module_concurrency` handlers at once (fewer when the module asks, as
  rate-limited sources do), all under the scan-wide `max_concurrency`.
- **Scans end.** A handler that runs longer than `handler_timeout_secs` (30
  minutes by default) is abandoned and logged, and what it had reported is
  kept, so one stuck module cannot hold a scan open. `max_scan_secs`
  (`scan --max-time`) stops a whole scan at a time limit. A running scan
  writes a heartbeat to its record every few seconds; a scan whose process
  died is closed as `ABORTED` the next time the database is opened, with its
  findings worked out from what it had, and `resume` continues it. `serve`
  stops its scans the same way on Ctrl+C or SIGTERM.
- **Bounded memory.** Module queues hold up to `queue_memory_mb` of waiting
  event data. Past that, new events are queued by id and read back from the
  database when a handler is free, so a slow module behind a fast one costs
  disk, not memory. A batch of events that cannot be written is retried; if
  it still fails the scan ends as `FAILED` instead of carrying on without its
  results.
- **Per-scan module state.** A module instance serves every scan in the process;
  what it remembers during a scan (what it has looked up, how much it has
  fetched) lives with that scan and is dropped when it ends.
- **Polite networking.** One HTTP client per scan, shared by every module.
  Requests to one host are capped (`per_host_limit`) whichever module sends
  them; a 429 or 503 is retried after `Retry-After`; bodies are capped.
- **Storage.** SQLite in WAL mode with one writer connection and a pool of
  read-only ones, so the UI's reads never wait on a scan's writes. Events are
  written in multi-row batches, each scan keeps its event count, and the schema
  is upgraded in place (`PRAGMA user_version`). The same queries run on a
  PostgreSQL server when the database setting is a `postgres://` URL.
- **Correlation.** Rules are parsed and compiled once, matched against an index
  of events by type, and run in parallel across cores.
- **Measured.** Each module's events handled, errors and time spent are kept
  per scan (`GET /api/scans/{id}/stats`, and the CLI's module health).
  `cargo test --release -p spiderfootplus-core --test bench -- --ignored --nocapture`
  runs the engine, correlation and storage benchmarks.

Because everything is events in and events out, adding a capability is just
adding a module — see [Add an integration](../guides/add-an-integration.md).

## The CLI, UI and API

All three are clients of the same engine and the same OpenAPI contract. The CLI
can run a scan locally, or drive a running server with `--server`; either way the
behaviour and the data are identical.
