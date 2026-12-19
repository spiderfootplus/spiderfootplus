# Roadmap

Goal: easy to use, and powerful enough that you stop needing a separate recon
tool, port scanner, vulnerability scanner and URL crawler alongside it.

This file says what is done, what comes next and what is deliberately left
out. The [changelog](CHANGELOG.md) has the detail of each release.

## Done

**Engine**
- Event bus with de-duplication, bounded concurrency, stop, pause and resume.
- Scans always end: a time limit per scan and per module call, crashed scans
  are closed and can be resumed, a failing disk fails the scan instead of
  losing results.
- Bounded memory: waiting events past a limit are kept on disk.
- SQLite or PostgreSQL storage with paged reads, streamed exports, `prune`
  and scheduled retention.
- 187 event types and 50 correlation rules that grade findings with their
  evidence.
- Target types: domain, IPv4, IPv6, netblock, ASN, email, phone, name,
  username, bitcoin address.
- IPv6 addresses are followed like IPv4 ones wherever the source has IPv6
  data.

**Collection**
- 88 native modules: DNS (records, brute force, posture, passive DNS, PTR),
  certificate transparency, HTTP probing and crawling, technology and WAF
  detection with versions and end-of-life checks, CVE lookup with KEV and
  EPSS, TLS, mail security, cloud buckets and ranges, takeover checks,
  secrets, typosquats, breach and infostealer exposure, and more.
- Native modules for thirteen third-party sources, used with your own key:
  Shodan, VirusTotal, SecurityTrails, AlienVault OTX, AbuseIPDB, Censys,
  GreyNoise, IPinfo, Hunter, ProjectDiscovery Chaos, LeakIX, FullHunt and
  urlscan.io (no key needed).
- A TCP port scanner with port profiles, rate limiting and service
  fingerprints.
- A template vulnerability scanner with 57 bundled checks, expression
  matchers, raw requests and chained requests, and an importer for public
  template sets that refuses what the engine cannot run or what does more
  than observe.
- Every target type starts a scan that finds something with the default
  build: a netblock or ASN is expanded into its hosts, a phone number, a
  name and a bitcoin address each have a module that starts from them.
- 209 legacy Python modules through the bridge (`--features legacy`), and a
  Docker image tagged `legacy` that has them loaded.

**Interfaces**
- CLI with reports (HTML, PDF, Markdown), diff, dossier, `watch` for
  recurring scans with alerts, profiles and scope rules.
- A full-screen terminal interface (`tui`): scans, findings, events and a
  scan as it runs, on the local database or read-only on a server.
- REST API with bearer tokens (named, with a role: read-only, operator or
  full), an OpenAPI document and a live event stream.
- Web UI: live scans, grade, findings with evidence, event table,
  relationship graph, changes since the last scan, monitors, settings,
  module options for one scan, and marking an event as a false positive.
- Exports: JSON, CSV, GEXF, SARIF and an Excel workbook.
- MCP server for AI agents.
- Python and TypeScript SDKs.
- `summarize`: an executive brief written by Claude with your own key.
- Optional Spiderfootplus Cloud push.
- `import spiderfoot`: scans and saved API keys brought over from a
  SpiderFoot 4 database.

**Distribution**
- Release binaries for Linux, macOS and Windows with checksums and build
  provenance, a Docker image, crates.io, Homebrew, Scoop, and a GitHub
  Action for CI.
- One-step server deployment: the Docker image runs the web UI and API by
  default, with `compose.yaml` (HTTPS through Caddy), a Render Blueprint,
  a Fly.io app and Railway settings.

**Benchmarks**
- A scripted comparison with SpiderFoot (`scripts/benchmark/bench.py`),
  with results on three targets in `docs/benchmarks`.

## Next

In this order:

1. **More native ports of keyed sources.** Thirteen are native now. Intelligence X,
   DNSDumpster, BuiltWith and the rest still run through the Python bridge. Each port
   removes the Python dependency for the people who use that source.
2. **Benchmark results on more targets.** The page reports three, two of
   them test labs; a larger organisation and the footprint and investigate
   use cases are still to be measured.
3. **More of the public template format.** DNS questions, `json`
   extractors, `tcp` entries that read a port's banner and `ssl` entries
   that read a host's certificate are in. Not in: entries that open their
   own sockets (`tcp` entries that send data, `ssl` entries that try TLS
   versions or ciphers; they belong in a module that `--strict` drops),
   importing `tcp` and `ssl` templates from public sets, and templates
   that report on extraction alone.
4. **The event types no native module produces yet.** 148 of the 187 are
   produced natively. Most of the rest have no source that still works
   without payment (defacement archives, paste sites, job titles, leaked
   password hashes).

## Before 1.0

A 1.0 is a promise that three things stop changing under the people who
build on them. None of them is frozen yet:

- **The event taxonomy** (`data/event_types.json`): a type is not renamed
  or removed, and what it holds does not change, without a major version.
- **The configuration file and the environment variables**: a key keeps
  its name and its meaning; a new key has a default that changes nothing.
- **The REST API** (`openapi.yaml`) and the JSON the CLI prints with
  `--json`: fields are added, not renamed or removed.

Also before 1.0: the packages that are generated but not yet submitted
(winget, the AUR).

## Later

- SYN port scanning on Windows and macOS (it works on Linux; connect
  scanning stays the default).
- Multi-user access with roles.
- A Rust client crate alongside the Python and TypeScript SDKs.

## Not planned

- Exploitation, credential brute forcing, or anything that changes remote
  state. Spiderfootplus observes and reports.
- Shipping shared API keys. Keyed sources use the operator's own key.
- Storing plaintext credentials from breach data.
