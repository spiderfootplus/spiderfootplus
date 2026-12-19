# AGENTS.md

Notes for coding agents working in this repository. Humans: start with
[README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md); this file adds the
details an agent needs to make a change that passes CI the first time.

## What this is

Spiderfootplus (command `spiderfootplus`) is an OSINT and attack-surface scanner written in Rust.
A target is seeded onto a typed event bus; modules watch event types and emit new
ones until nothing new is found; correlation rules then turn the event graph into
graded findings. The CLI, the REST API + web UI (`spiderfootplus serve`) and the MCP
server (`spiderfootplus mcp`) are all clients of the same engine.

Repository: <https://github.com/spiderfootplus/spiderfootplus>. Use that slug in
every link, script default and badge.

## Layout

| Path | What lives there |
| --- | --- |
| `crates/spiderfootplus-core` | event model and taxonomy, scan engine, store (SQLite or PostgreSQL), HTTP client, correlation engine, exports |
| `crates/spiderfootplus-modules` | native Rust modules, one file each, registered in `src/lib.rs` |
| `crates/spiderfootplus-templates` | YAML vulnerability-template engine; bundled templates in `templates/` |
| `crates/spiderfootplus-api` | axum REST API, `static/openapi.yaml`, embedded web UI (`static/index.html` + `static/ui/`) |
| `crates/spiderfootplus-python` | pyo3 bridge for legacy Python modules, behind the `legacy` feature |
| `crates/spiderfootplus-cli` | the `spiderfootplus` binary: CLI commands, reports, MCP server |
| `sdks/` | Python and TypeScript clients for the REST API; `check_routes.py` keeps them in step with `openapi.yaml` |
| `correlations/` | correlation rules, one YAML file per rule; `template.yaml` is a starter, not a rule |
| `data/event_types.json` | the event taxonomy; every type a module watches or emits must be here |
| `modules/legacy`, `modules/shim` | legacy Python modules and the bridge shim |
| `docs/` | user and contributor docs (index in `docs/SUMMARY.md`) |
| `scripts/` | release install scripts (`install.sh`, `install.ps1`), `package.sh`, `package-managers.py` (Homebrew, Scoop, winget, AUR), `vendor-crate-data.py`, the Docker images' entry point (`docker-entrypoint.sh`) and their smoke test (`image-smoke.sh`), the SpiderFoot benchmark (`benchmark/`), the README's terminal demo (`demo/`) and `legacy-port-checklist.py` |
| `Dockerfile`, `Dockerfile.legacy`, `compose.yaml`, `render.yaml`, `fly.toml`, `railway.json` | the images and the files that deploy them; explained in `docs/guides/deploying.md` |

## Build and test

```sh
cargo build --locked                         # debug build
cargo build --release --locked               # target/release/spiderfootplus
cargo test --workspace --locked
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

These four (build, test, clippy, fmt) are the CI gate in `.github/workflows/ci.yml`
and must all pass, on Linux and Windows. macOS is not in per-PR CI (its
runners are expensive and often unavailable); the release workflow builds and
smoke-tests both macOS targets. CI also runs:

- **msrv**: `cargo build --workspace --locked` on Rust **1.89**, the
  `rust-version` in `Cargo.toml` (the locked dependencies need it). Do not use
  language or std features newer than 1.89 in default-feature code, and do not
  add a default dependency whose `rust-version` is above 1.89.
- **legacy**: `pip install -r modules/requirements.txt`, then
  `cargo build -p spiderfootplus --features legacy --locked`, a smoke run of
  `spiderfootplus --legacy modules/legacy modules`, the offline checks of
  ported legacy modules (`python -I modules/tests/legacy_ports.py modules`),
  and the bridge's tests:
  `python -I modules/tests/test_bridge.py modules` and
  `cargo test -p spiderfootplus-python --features legacy --locked`. pyo3 0.30
  needs Rust 1.85+, below the workspace floor.
- **legacy image**: builds `Dockerfile.legacy`, checks the legacy modules
  load in it, and runs `bash scripts/image-smoke.sh <image>`: the image must
  come up as a server on `PORT`, answer `/healthz`, keep its data in `/data`
  and run as the owner of that folder. `Dockerfile` shares the entry point
  and settings and is only built by the release, which runs the same script
  on both images before pushing. Change the two Dockerfiles together.
- **web ui**: `node --test crates/spiderfootplus-api/tests/ui/lint.test.mjs
  crates/spiderfootplus-api/tests/ui/lib.test.mjs` (static checks and unit
  tests, no dependencies), then `node
  crates/spiderfootplus-api/tests/ui/smoke.mjs --require`, which opens every
  page in headless Chrome against a freshly built binary and fails on a
  script error.
- **sdks**: `python sdks/check_routes.py` (every route in `openapi.yaml`
  has a method in both SDKs), the benchmark script's tests
  (`python -I scripts/benchmark/test_bench.py`), then each SDK's own tests
  (`python -m unittest discover -s tests` in `sdks/python`, `npm ci && npm
  test` in `sdks/typescript`).
- **coverage**: `cargo llvm-cov` over the workspace, written to the job
  summary. A report, not a gate.
- **postgres**: `cargo test --workspace --locked` again with
  `SPIDERFOOTPLUS_TEST_POSTGRES` set to a PostgreSQL service, so the tests
  that use `Store::open_for_tests()` run on PostgreSQL too.
- **syn scan (root)**: the tests of `spiderfootplus-modules` whose name
  has `syn::` or `syn_scan`, run under `sudo`, including the ignored one
  that SYN-scans the runner itself. A SYN scan needs a raw socket and runs
  on Linux only, so this job is the only place the packets are really sent.
- **cargo-deny** (`deny.toml`): advisories, licences, bans, sources. It
  passes. The upstream advisories that cannot be fixed on Rust 1.89 are
  listed in `deny.toml`, each with the reason it does not apply; remove an
  entry when its fix becomes reachable, and check your change adds no new one.

The tests in `tests/properties.rs` (core and templates) draw their inputs
from a seeded generator; a failure prints the input. `SFP_PROPTEST_CASES`
raises the number of cases.

Quick manual checks with the built binary:

```sh
spiderfootplus modules            # 88 native modules
spiderfootplus rules              # correlation rules
spiderfootplus templates          # vulnerability templates
spiderfootplus try crtsh DOMAIN_NAME example.com   # run one module on one input
```

### Windows

- Rust needs the MSVC C++ Build Tools (`winget install
  Microsoft.VisualStudio.2022.BuildTools`, workload
  `Microsoft.VisualStudio.Workload.VCTools`).
- Build from PowerShell or cmd, not Git Bash: Git Bash puts its own `link`
  ahead of MSVC's `link.exe`, and linking fails with `link: extra operand`.
- `~/.cargo/bin` may be missing from `PATH` in non-login shells.

## Conventions

- **Detect-only.** Modules and templates observe and report; they never exploit,
  brute-force credentials, or change remote state.
- **User keys only.** A keyed data source declares an `api_key` option and uses
  the operator's key. Never commit or ship a shared key. Mask secrets in output.
- **No plaintext credentials.** Breach and infostealer modules report counts,
  dates and sources only.
- **Events in, events out.** Modules never call each other. A new event type goes
  in `data/event_types.json` first. Register a new module in
  `crates/spiderfootplus-modules/src/lib.rs`.
- **Proxy-aware.** Use the shared HTTP client so `--proxy` / `--tor` apply. A
  module that opens raw TCP connections bypasses the proxy, so it must carry the
  `rawtcp` flag in its `ModuleMeta`; `--strict` drops every module with that flag.
- **Shared helpers, not the library.** YAML is read and written through
  `spiderfootplus_core::yaml`; DNS is asked through `dns::Dns` in the modules
  crate, which asks for IPv4 and IPv6 together; "is this address public" and
  `host:port` text come from `net.rs` there. A module that keeps its own copy
  drifts from the others.
- **One query, two databases.** The store's SQL goes through `store/db.rs`
  and must run on SQLite and PostgreSQL: `?` for values, text and 64-bit
  integer columns only, no `rowid`, `PRAGMA` or `INSERT OR ...` outside a
  branch on `is_postgres()`. A test that needs a database calls
  `Store::open_for_tests()`.
- **CHANGELOG.** Add user-facing changes under `## [Unreleased]` in
  `CHANGELOG.md` (Keep a Changelog format).
- **Counts in prose.** The README quotes module, template, detector, rule and
  event-type counts. If your change moves one, update the README; the website
  computes its numbers from this repo at build time and needs no edit.
- **Commits.** One logical change per PR. The project uses DCO sign-off
  (`git commit -s`).
- **Security issues** go through GitHub private vulnerability reporting
  ([SECURITY.md](SECURITY.md)), never a public issue.

## Common tasks

- **Add a module:** [docs/guides/add-an-integration.md](docs/guides/add-an-integration.md)
- **Add a template:** [docs/guides/writing-a-template.md](docs/guides/writing-a-template.md)
- **Add a correlation rule:** [docs/guides/writing-a-correlation-rule.md](docs/guides/writing-a-correlation-rule.md)
- **Change an API route:** update `crates/spiderfootplus-api/src/lib.rs` *and*
  `crates/spiderfootplus-api/static/openapi.yaml`. axum 0.8 path params are written
  `/{id}`, not `/:id`; the `router_builds` test catches the old syntax, and
  `openapi_documents_every_route` fails if a route is missing from the spec.
  Add the matching method to both SDKs (`sdks/python`, `sdks/typescript`);
  `python sdks/check_routes.py` fails otherwise.
- **Change the web UI:** plain ES modules and CSS in
  `crates/spiderfootplus-api/static/ui/`, no build step, embedded with
  `include_bytes!`. A new file must be added to `ASSETS` in `src/lib.rs` (a test
  checks). Interpolate with the `html` tagged template from `lib.js`, which
  escapes every value; never build markup by string concatenation. The page
  runs under a strict CSP: no inline scripts, nothing from other origins. In a
  debug build, `SPIDERFOOTPLUS_UI_DIR=crates/spiderfootplus-api/static
  spiderfootplus serve` reads the UI from disk, so edits need only a reload.
  Run the two `node` commands of the **web ui** CI job before you push; the
  lint fails on markup built outside `html`, a direct `fetch()`, an inline
  handler or an import of a name that is not exported.

## Releasing

- Bump `version` under `[workspace.package]` in `Cargo.toml` **and** the
  five `version = "=X.Y.Z"` entries for the workspace's own crates under
  `[workspace.dependencies]` (crates.io needs them; the build fails if they
  disagree). Move `## [Unreleased]` in `CHANGELOG.md` to the new version.
- Push a `vX.Y.Z` tag. `.github/workflows/release.yml` builds the four
  targets, publishes the GitHub release and the Docker image, then
  publishes the six crates to crates.io and pushes the Homebrew formula
  (`spiderfootplus/homebrew-tap`) and Scoop manifest
  (`spiderfootplus/scoop-bucket`), both generated by
  `scripts/package-managers.py`. The same script writes the winget
  manifests and the AUR package (`spiderfootplus-bin`); the workflow keeps
  them as the run's `winget-and-aur` artifact and does not send them:
  winget takes a pull request to `microsoft/winget-pkgs`
  (`winget validate --manifest <folder>` checks them first), the AUR a push
  from an account with a key there. Secrets: `CARGO_REGISTRY_TOKEN`,
  `HOMEBREW_TAP_DEPLOY_KEY`, `SCOOP_BUCKET_DEPLOY_KEY`; a missing one skips
  that step with a warning.
- A crate is packaged from its own folder, so files a crate embeds from
  elsewhere in the repository (`data/`, `correlations/`, the starter config,
  the issue forms, the Python bridge shim) are found by its `build.rs`,
  which reads `bundled/` when present. `scripts/vendor-crate-data.py` fills
  `bundled/` before `cargo publish`; never commit it. A new `include_str!`
  of a file outside the crate's folder must go through the same route.
- The SDKs have their own version: bump both `sdks/python/pyproject.toml`
  and `sdks/typescript/package.json`, then push an `sdk-vX.Y.Z` tag
  (`sdks-release.yml`; secrets `PYPI_API_TOKEN`, `NPM_TOKEN`).

## Website

<https://spiderfootplus.com> is built from a separate, private repository
(`spiderfootplus/spiderfootplus-web`). Each build clones this repository and
renders pages from it, and the site redeploys daily, so:

- **Docs** in `docs/` become `/docs/*` pages. Edit them here. Every page must
  be listed in `docs/SUMMARY.md`, or the site build fails.
- **Catalog pages** (`/modules`, `/templates`, `/rules`, `/events`) come from
  the `module_meta!` blocks, template and rule YAML, `data/event_types.json` and
  the built-in profiles in `profiles.rs`. A new module, template or rule gets
  its page automatically. If you change the shape of one of those sources, say
  so in the PR: the site's readers fail the build rather than guess.
- **Numbers** on the site (modules, templates, rules, event types, detectors,
  latest release from `CHANGELOG.md`, MSRV from `Cargo.toml`) are read the
  same way; never type them into the site.
- The mark is drawn twice: `assets/brand/mark.svg` here and the site's
  `components/site-logo.tsx`. Change both together.
