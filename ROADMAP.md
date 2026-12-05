# Roadmap

Goal: easy for users, and powerful enough that they stop needing a separate
recon tool, port scanner, vulnerability scanner and URL crawler alongside it.

Order: technical depth first, polish later. Launch = Web UI + CLI + API;
SDK after.

## Phase 1 — foundation (v1.0)

- [x] Rust engine: event bus, de-dup, bounded concurrency, stop/pause/resume
- [x] SQLite storage, scan log, per-scan config
- [x] Target classification (domain, IP, v6, netblock, ASN, email, phone, name, username, bitcoin)
- [x] Event-type taxonomy (170) and correlation rules (42)
- [x] CLI: scan, scans, show, events, delete, try, modules, types, rules, templates, correlate, export, report, diff, config, completions, serve — coloured/aligned read-out on a tty, plain and pipeable when redirected
- [x] REST API with bearer auth and SSE stream
- [x] Legacy Python module bridge (205 modules)
- [x] Native modules: dns_resolve, crtsh, http_probe, port_scan
- [x] Correlation engine runs after every scan
- [x] OpenAPI spec; CLI `--server` so CLI, UI and API share one contract
- [x] Native modules: archive URL + parameter crawler; DNS records (MX/NS/TXT/SPF/DMARC/CAA); TLS certificate; security headers + cookies; robots/sitemap/security.txt; domain registration (whois/RDAP → registrar, contacts, dates)
- [x] Template vulnerability scanner (own YAML format + importer for public template sets; `spiderfootplus templates`; 19 bundled checks for exposed secrets, configs and panels)
- [x] Port scanner: port profiles (top100/top1000/full), rate limiting, service naming, protocol-aware banners (SYN mode still TODO)
- [x] Fix API-changed legacy modules (VT v3, Etherscan v2, Censys Platform, DNSDumpster API, filemeta, zone transfer, accounts); tech fingerprinting and secrets are covered by the native `tech_detect` and `secret_scan`
- [x] Exports: JSON, CSV, GEXF (`spiderfootplus export`, GET /api/scans/:id/export)
- [x] Web UI: scan list, new-scan with profile + module picker, results table with filter, findings, force-graph, log, export buttons
- [ ] Release pipeline: signed binaries Linux/macOS/Windows, Docker image
- [x] API keys from the UI, stored encrypted

## Phase 2 — ahead

- [ ] Native ports of the 30 most-used legacy modules
- [x] Subdomain brute force with mutations, in-process (dns_brute, wildcard detection)
- [x] HTTP technology fingerprinting (`tech_detect`: ~90 technologies from headers, cookies, markup and script URLs; versions; end-of-life check against vendor release policies)
- [x] Multi-target scans (positional or --targets-file); scan profiles (`-p quick|standard|web|passive|full`, custom ones via `spiderfootplus profiles save`, `--set module.option=value`)
- [x] Recurring scans with diffs and webhooks (`spiderfootplus watch <target> --every 6h`, or `--once` for cron/Task Scheduler with exit code 3 on change)
- [x] Graph filtering, clustering, collapse in the UI
- [x] Module health: nightly endpoint check (`spiderfootplus health`)
- [x] Dead modules flagged in the UI (Settings → Data sources; the module picker)
- [ ] IPv6 everywhere
- [ ] SDK: Rust crate (semver) → Python → TypeScript, generated from OpenAPI
- [ ] Optional LLM assist (bring your own key)
- [ ] PostgreSQL optional backend; multi-user with roles
