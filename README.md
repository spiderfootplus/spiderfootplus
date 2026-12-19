<img src="assets/brand/mark.svg" width="56" alt="Spiderfootplus mark">

# Spiderfootplus

[![CI](https://github.com/spiderfootplus/spiderfootplus/actions/workflows/ci.yml/badge.svg)](https://github.com/spiderfootplus/spiderfootplus/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/spiderfootplus/spiderfootplus?sort=semver)](https://github.com/spiderfootplus/spiderfootplus/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

Attack-surface and OSINT automation that finishes its scans.
**Website: [spiderfootplus.com](https://spiderfootplus.com)**

Give it a domain, IP, netblock, ASN, email, phone number, name, username or
crypto address. Dozens of modules query public sources, probe what they find,
and feed each other through a typed event bus until nothing is left to discover.
Correlation rules then turn the raw graph into findings, and every run gets a
grade and a report.

One binary. Terminal, web UI, REST API and an MCP server share the same engine
and the same contract.

<p>
  <img src="assets/demo/scan.gif" width="99%" alt="A terminal recording: spiderfootplus scan spiderfootplus.com -p passive shows a live progress panel, then a summary and findings; spiderfootplus dossier last then prints the domain's registrar, addresses, reputation, subdomains and two findings">
</p>

<p>
  <img src="assets/screenshots/overview.png" width="49%" alt="The web UI's overview of a scan: posture grade, counts of what was found and the top findings">
  <img src="assets/screenshots/graph.png" width="49%" alt="The web UI's relationship graph of a scan, with a filter for each event type">
</p>
<p>
  <img src="assets/screenshots/tui.svg" width="99%" alt="The terminal interface on a scan of example.com: status, grade, counts of what was found by type, and the top finding">
</p>

> ⚠️ **Authorised use only.** Spiderfootplus actively contacts systems (DNS
> brute force, port scanning, HTTP/TLS probing, vulnerability templates). Run it
> **only against assets you own or are explicitly authorised, in writing, to
> assess.** You are responsible for your use of this tool and for complying with
> all applicable laws. See [Responsible use](#responsible-use) below.

## What it does

| Area | What you get |
| --- | --- |
| **Discovery** | DNS resolution & brute force, certificate transparency, passive DNS, web archives, reverse-IP, ASN → netblock → host expansion |
| **Probing** | HTTP fingerprinting, TLS certificate & protocol posture, security headers, cookie flags, CORS, WAF/CDN detection, TCP connect port scan |
| **Vulnerability checks** | 57 YAML exposure templates (nuclei-compatible format + importer), 43 secret detectors, version → CVE enrichment (NVD) graded by CISA KEV / FIRST EPSS / public-exploit references |
| **Attack-surface pivots** | origin-server discovery behind a CDN, favicon-hash reverse pivot through scan databases (Shodan/FOFA, your key), GraphQL engine fingerprinting, cloud-bucket & cloud-range checks |
| **Intelligence** | threat/reputation feeds, breach & infostealer exposure (counts & sources, never plaintext credentials), people/username/org pivots across 187 entity & relationship types |
| **Your keys, more depth** | native modules for Shodan, VirusTotal, SecurityTrails, AlienVault OTX, AbuseIPDB, Censys, GreyNoise, IPinfo, Hunter, ProjectDiscovery Chaos, LeakIX and FullHunt use your own API key and skip themselves without one; urlscan.io needs none |
| **Correlation** | 50 built-in rules flag what matters (expired/mismatched certs, open buckets, exposed admin panels, stale hosts, cross-source malicious hits) and produce a graded report |
| **OPSEC** | `--proxy` / `--tor` to route traffic, `--strict` to drop modules that would leak your IP past a proxy, and a per-scan exposure summary |
| **Legacy runtime** | an optional, feature-gated Python bridge runs community modules unchanged while they are ported to Rust |

88 native Rust modules today. The default build needs nothing but the binary —
no API key is required to get a first useful result, whatever the target is:
a domain, an address, a netblock, an ASN, an email, a phone number, a
person's name, a username or a bitcoin address.

## Install

**Prebuilt binaries** (Linux x86_64, Windows x86_64, macOS Apple silicon
and Intel) — from the
[latest release](https://github.com/spiderfootplus/spiderfootplus/releases/latest):

```sh
# Linux/macOS: downloads, verifies the SHA256 checksum, installs to ~/.local/bin
curl -fsSL https://github.com/spiderfootplus/spiderfootplus/releases/latest/download/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://github.com/spiderfootplus/spiderfootplus/releases/latest/download/install.ps1 | iex
```

**Homebrew** (macOS, Linux) and **Scoop** (Windows):

```sh
brew install spiderfootplus/tap/spiderfootplus
```

```powershell
scoop bucket add spiderfootplus https://github.com/spiderfootplus/scoop-bucket
scoop install spiderfootplus/spiderfootplus
```

**With Cargo** (Rust 1.89+):

```sh
cargo install --locked spiderfootplus
```

**Docker**:

```sh
docker run --rm -v "$PWD:/data" ghcr.io/spiderfootplus/spiderfootplus scan example.com
```

The `:legacy` tag is the same image with Python and the 209 legacy modules
loaded (`ghcr.io/spiderfootplus/spiderfootplus:legacy`).

**On a server or in the cloud**: with no command the image runs the web UI
and API, with its data in `/data`.

```sh
curl -fsSLO https://raw.githubusercontent.com/spiderfootplus/spiderfootplus/main/compose.yaml
docker compose up -d && docker compose logs spiderfootplus   # prints the sign-in link
```

[Deploying to a server or the cloud](docs/guides/deploying.md) has HTTPS,
Railway, Render and Fly.io.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/spiderfootplus/spiderfootplus)

**From source**:

```sh
git clone https://github.com/spiderfootplus/spiderfootplus
cd spiderfootplus
cargo build --release --locked
./target/release/spiderfootplus --help
```

On Windows, building from source needs the MSVC C++ Build Tools
(`winget install Microsoft.VisualStudio.2022.BuildTools` with the
"Desktop development with C++" workload).

<details>
<summary>Legacy Python module runtime (optional)</summary>

Needs Python 3 and Rust 1.89+.

```sh
pip install -r modules/requirements.txt
cargo build --release --features legacy
./target/release/spiderfootplus --legacy modules/legacy modules
```
</details>

## Quickstart

```sh
# Footprint scan of a domain, streamed to the terminal
spiderfootplus scan example.com

# Hide your IP behind Tor, and drop the checks that would bypass the proxy
spiderfootplus scan example.com --tor --strict

# Pick modules, JSON output for piping
spiderfootplus scan example.com -m dns_resolve,crtsh,http_probe -o json > out.json

# A shareable graded report for a ticket or wiki
spiderfootplus report <scan-id> -o md --out recon.md
```

### Sample output

```
$ spiderfootplus scan example.com

  example.com  ·  footprint  ·  27 modules

  INTERNET_NAME            www.example.com                      dns_resolve
  IP_ADDRESS               93.184.216.34                        dns_resolve
  SSL_CERTIFICATE_ISSUED   CN=example.com (DigiCert)            tls_cert
  TCP_PORT_OPEN            93.184.216.34:443                    port_scan
  SOFTWARE_USED            nginx 1.18.0                         http_probe
  VULNERABILITY_CVE_HIGH   nginx 1.18.0: CVE-2021-23017 (CVSS   cve_lookup
                           9.8, public exploit available) ...

  Grade: B   ·   318 events   ·   2 findings   ·   41s

  Findings
  OSI-01  Expired TLS certificate on legacy.example.com   (Medium)
  OSI-02  Directory listing enabled at /backups/           (Low)
```

Output is coloured and aligned on a terminal; piped or redirected (or with
`--output json|csv`, or `NO_COLOR` set) it falls back to plain tab-separated
text. `-v`/`-vv`/`-vvv` raise log detail, `-q` silences it.

## Common commands

```sh
spiderfootplus scan example.com example.org 10.0.0.0/24   # several targets at once
spiderfootplus scan -f targets.txt                        # or one per line from a file
spiderfootplus scan jsmith --as username                  # usernames and names need --as (or username:jsmith)
spiderfootplus init                                       # starter config, readiness check, next steps
spiderfootplus try crtsh DOMAIN_NAME example.com          # run one module on one input
spiderfootplus scans                                      # list stored operations
spiderfootplus show <scan-id>                             # status, type counts, findings
spiderfootplus tui                                        # full-screen: scans, findings, events, changes
spiderfootplus diff <old-id> <new-id>                     # compare two scans of a target
spiderfootplus prune --older-than 90d                     # delete old scans, shrink the database
spiderfootplus import spiderfoot --keys                   # bring scans and API keys over from SpiderFoot
spiderfootplus summarize                                  # executive brief by Claude (your own key)
spiderfootplus watch example.com --every 6h               # re-scan on a schedule, alert on change
spiderfootplus rules                                      # list correlation rules
spiderfootplus serve                                      # web UI + REST API on 127.0.0.1:5001
spiderfootplus mcp                                         # expose the engine over MCP (stdio JSON-RPC)
spiderfootplus modules -u footprint                        # see what a use case runs
```

Configuration: `spiderfootplus init` writes a starter config that is found
automatically (`spiderfootplus config` shows which file and database are in
use; scans go to one database in your data folder), or use
`SPIDERFOOTPLUS_*` environment variables (`SPIDERFOOTPLUS_API_KEY_<MODULE>`,
`SPIDERFOOTPLUS_PROXY=socks5://127.0.0.1:9050`, `SPIDERFOOTPLUS_DATABASE`). Keyed data sources
(Shodan, HIBP, NVD, …) use **your own API key** — none ships with the tool.

## Interfaces

- **CLI** — `spiderfootplus`, the primary interface.
- **Terminal interface** — `spiderfootplus tui` browses the same scans full-screen: start a scan and follow it, read each finding with its evidence, filter events, mark false positives, see what changed since the previous scan ([guide](docs/guides/tui.md)).
- **REST API + web UI** — `spiderfootplus serve` (bearer-auth on by default; prints a token). All routes under `/api` take `Authorization: Bearer <token>`. The web UI at `http://127.0.0.1:5001` starts scans, follows them live, and shows the posture grade, findings with their evidence, a searchable event table, a filterable relationship graph and what changed since the previous scan; API keys can be set from its Settings page.
- **Spiderfootplus Cloud** — `spiderfootplus cloud login`, then `scan --push` or `cloud push` keeps results in your account on [spiderfootplus.com](https://spiderfootplus.com/account), private and encrypted, with a Changes view between runs. Optional: nothing leaves your machine unless you push it ([guide](docs/guides/cloud.md)).
- **CI** — `scan --fail-on high` exits 5 on findings; `-o sarif` feeds GitHub code scanning; the repository is a GitHub Action ([guide](docs/guides/ci.md)).
- **MCP server** — `spiderfootplus mcp` lets an agent (Claude, Cursor, VS Code, Codex…) run scans, follow them, and work through findings, evidence, raw data and changes; `spiderfootplus mcp config` prints the setup snippet for your client ([reference](docs/cli/reference.md#mcp--drive-spiderfootplus-from-an-ai-agent)).
- **SDKs** — typed [Python](sdks/python) and [TypeScript](sdks/typescript) clients for the REST API, with helpers to wait for a scan, page through events and stream them live ([guide](docs/guides/sdks.md)).

<details>
<summary>REST API routes</summary>

| Method | Route | |
| --- | --- | --- |
| GET | `/api/modules` | module metadata |
| GET | `/api/event-types` | the taxonomy |
| POST | `/api/scans` | `{ "target": "example.com", "use_case": "footprint" }` or `"modules": [...]` |
| GET | `/api/scans?limit=100&offset=0`, `/api/scans/:id` | list (newest first; `X-Total-Count` has the total) / detail |
| GET | `/api/scans/:id/events?type=IP_ADDRESS&limit=500&after=<event-id>` | results; `after` continues from the last event of the previous page |
| GET | `/api/scans/:id/summary` | counts per type |
| GET | `/api/scans/:id/correlations` | findings from the correlation rules |
| GET | `/api/scans/:id/grade` | posture grade (A–F) and score |
| GET | `/api/scans/:id/diff?against=<id>` | what changed since an earlier scan (default: the previous scan of the target) |
| GET | `/api/rules` | correlation rules with their descriptions |
| GET | `/api/keys` | modules that take an API key, and whether each has one (never the key) |
| PUT, DELETE | `/api/keys/:module` | store `{ "key": "…" }` in the encrypted key store, or remove it |
| GET | `/api/scans/:id/export?format=json\|csv\|gexf\|sarif\|xlsx` | export the scan |
| GET | `/api/scans/:id/stream` | server-sent events while running |
| POST | `/api/scans/:id/stop` `/pause` `/resume` | control |
| DELETE | `/api/scans/:id` | delete a scan |
| PUT | `/api/scans/:id/false-positives` | mark or unmark events as false positives |
| GET | `/api/scans/:id/stats`, `/api/scans/:id/logs` | per-module counts and timings / the scan's log |
| GET, POST | `/api/tokens`, DELETE `/api/tokens/:id` | named API tokens, each with a role (read-only, operator, full) |
| GET, POST | `/api/monitors` | recurring scans with alerts |
| GET | `/healthz` | `ok`, without a token, for a platform's health check |

The full list is in the OpenAPI document (`GET /api/openapi.json`).

</details>

## Documentation

Read them on the website at [spiderfootplus.com/docs](https://spiderfootplus.com/docs),
alongside a page for every [module](https://spiderfootplus.com/modules),
[template](https://spiderfootplus.com/templates) and
[correlation rule](https://spiderfootplus.com/rules).
The full docs live in [`docs/`](docs/README.md): [installation](docs/getting-started/installation.md),
[quick start](docs/getting-started/quickstart.md),
[migrating from SpiderFoot](docs/guides/migrating-from-spiderfoot.md), the [CLI reference](docs/cli/reference.md),
[architecture](docs/concepts/architecture.md), and guides for
[adding an integration](docs/guides/add-an-integration.md),
[writing a template](docs/guides/writing-a-template.md) and
[writing a correlation rule](docs/guides/writing-a-correlation-rule.md).

## Responsible use

Spiderfootplus is built for defenders, authorised penetration testers and
researchers assessing their own or explicitly in-scope assets.

- Scan **only** targets you own or are **authorised in writing** to assess. A
  provider API key, a public bug-bounty page, or a reachable host is **not**
  blanket authorisation.
- Scanning laws vary by jurisdiction and are not settled; if in doubt, consult a
  lawyer. [Scope: --skip and --only](docs/guides/scope.md) shows how to keep a
  scan inside what you are authorised to test.
- The breach/infostealer modules report **counts, dates and sources only** —
  never plaintext credentials — by design.
- You are solely responsible for your use of this tool.

This software is provided under the Apache License 2.0 **"AS IS", without
warranties or conditions of any kind, and without liability** (see sections 7
and 8 of the [LICENSE](LICENSE)).

## Project layout

```
crates/spiderfootplus-core      event model, module trait, orchestrator, storage, HTTP client, correlation
crates/spiderfootplus-modules   native Rust modules
crates/spiderfootplus-templates template vulnerability-check engine, format and importer
crates/spiderfootplus-python    bridge for legacy Python modules (feature "legacy")
crates/spiderfootplus-api       REST API + embedded web UI
crates/spiderfootplus-cli       the `spiderfootplus` binary (CLI + MCP server)
correlations        correlation rules (YAML; template.yaml is a starter, not a rule)
data                event_types.json (the taxonomy)
modules             legacy Python modules and their bridge shim
docs                user and contributor documentation
```

## Contributing & security

- Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and the
  [Code of Conduct](CODE_OF_CONDUCT.md).
- Found a security issue? Please **do not** open a public issue — see
  [SECURITY.md](SECURITY.md) for private reporting.
- Changes are tracked in [CHANGELOG.md](CHANGELOG.md).
- Using a coding agent? [AGENTS.md](AGENTS.md) has the build, test and
  convention notes it needs.

## Licence

Apache-2.0. Third-party components and their licences are listed in
[`NOTICE`](NOTICE). Spiderfootplus is an independent project inspired by, but not
affiliated with, SpiderFoot.
