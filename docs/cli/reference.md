# CLI reference

Every command. Run `spiderfootplus <command> --help` for the full flag list
and examples. [Flag conventions](conventions.md) covers what every command
shares: `--json`, data on stdout and messages on stderr, exit codes, and which
commands work against a server with `--server`.

## scan

Run a scan and stream results.

```sh
spiderfootplus scan <target...> [-p profile] [-m modules] [-u use-case] [--set module.option=value] [--skip list] [--only list] [-o format | --json] [-t types] [-x exclude] [-f targets-file] [--out file] [-n name]
```

* `<target...>` — one or more targets: domain, IP, netblock, ASN, email, phone (with `+` and country code) or bitcoin address. A username or a person's name looks like other words, so mark it: `--as username` / `--as name`, or write `username:jsmith` / `name:Jane Doe` (`"jsmith"` with literal quotes also still works).
* `--as <kind>` — read every target as this kind: `domain`, `ip`, `netblock`, `asn`, `email`, `phone`, `name`, `username` or `bitcoin`.
* `-p, --profile` — `quick`, `standard` (default), `web`, `passive`, `full`, or a saved profile. See [profiles and watch](../guides/profiles-and-watch.md).
* `-m, --modules` — comma list; replaces the profile's modules (dependencies are not added).
* `-u, --use-case` — run a use case's modules instead of a profile: `passive`, `footprint`, `investigate`, `all`.
* `--set` — `module.option=value` for this scan, repeatable (e.g. `--set port_scan.ports=80,443`).
* `--skip` — hosts, addresses or ranges to leave alone; comma list or a file with one per line. See [scope](../guides/scope.md).
* `--only` — stay within these hosts, addresses or ranges (same forms as `--skip`). See [scope](../guides/scope.md).
* `-o, --output` — `tab` (default), `json`, `csv`.
* `-t, --types` — only show these event types in the live stream.
* `-x, --exclude` — hide these event types from the live stream (still stored).
* `-f, --targets-file` — read targets from a file (one per line, `#` comments).
* `-j, --jobs` — scan this many targets at once (default 1). With more than one target, each prints a one-line result as it finishes; the full dashboard is used for a single target.
* `--out` — after the scan, write a full export; format from the extension (`.json/.csv/.gexf/.sarif`).
* `--max-time DURATION` — stop each scan after this long (`30m`, `2h`, `1h30m`) and keep what it found. The scan ends as `ABORTED`, its findings are still worked out, and `resume` continues it. Default: no limit.
* `--fail-on SEVERITY` — exit with code 5 when a finding of that severity or worse turns up (`critical`, `high`, `medium`, `low`, `info`); see [Attack surface in CI](../guides/ci.md).

## profiles / watch

```sh
spiderfootplus profiles [list --json]                     # list profiles
spiderfootplus profiles show <name>                       # modules and options
spiderfootplus profiles save <name> [--from p] [-m mods] [--set m.o=v] [--about text]
spiderfootplus profiles rm <name>
spiderfootplus watch <target> [-p profile] [--every 6h | --once] [--webhook url] [--set m.o=v] [--skip list] [--only list]
```

`watch --once` exits `0` when nothing changed and `3` when something did.

## scans / show / events

```sh
spiderfootplus scans [--json]                 # list stored scans
spiderfootplus show <scan-id> [--json]         # status, counts, findings, module health
spiderfootplus events <scan-id> [-t types] [-l limit] [--offset n] [--json]  # -t takes a comma list
spiderfootplus resume <scan-id> [--stream]     # continue a stopped scan, keeping its results
```

`resume` picks up a scan that was stopped, failed or paused: it re-reads the
events already collected and runs the modules that had not finished, appending
new results to the same scan. A scan that already finished is left alone.

## tui

```sh
spiderfootplus tui [scan-id]     # full-screen: scans, findings, events, module health, changes
```

An interactive view of the same scans, for a terminal: start a scan and follow
it, read each finding with its evidence, filter events, mark false positives.
`?` lists the keys. With `--server` it reads that server's scans, read-only.
See [The terminal interface](../guides/tui.md).

## report / diff

```sh
spiderfootplus report <scan-id> [-o text|md|json|html|pdf | --json] [--out file] [--open]  # full report
spiderfootplus report <scan-id> --brief                           # one-screen summary
spiderfootplus diff <old-id> <new-id> [-o text|md] [--out file]   # what changed
```

`--brief` (text output only) prints a one-screen summary — grade, the headline
counts and the top findings — to read at a glance or paste into a chat or ticket.

## summarize

```sh
spiderfootplus summarize [scan] [--effort low|medium|high|xhigh|max] [--out brief.md]
spiderfootplus summarize --dry-run     # show what would be sent, send nothing
```

A plain-language executive brief of a scan, written by Claude with your own
Anthropic key (`ANTHROPIC_API_KEY` or `spiderfootplus keys set anthropic`).
Opt-in: it sends a digest of the scan to the Anthropic API. See
[Executive briefs with Claude](../guides/summarize.md).

## dossier

```sh
spiderfootplus dossier <scan-id> [-o text|md] [--out file]
```

A one-screen **domain intelligence profile** built from a stored scan — everything
gathered about a domain, grouped for reading: **Identity** (registrar, dates,
nameservers), **Infrastructure** (IPs with geolocation and network owner, hosting /
DNS / mail providers), **DNS & mail** (MX, SPF, DMARC), **Technology**, **Web
footprint** (tracking IDs, e-mail addresses, look-alike domains), **Reputation**
(blocklist status), **Subdomains**, and a **Security** headline (grade + top
findings). Where `report` leads with security posture, `dossier` answers "tell me
everything about this domain" in one view. `-o md` writes the same profile as
Markdown to share or drop into a ticket.

For the most complete dossier, feed it a scan that ran every module. The `dossier`
profile does exactly that — all intel modules at common ports (no full 65,535-port
sweep), so it finishes far faster than `-p full`:

```sh
spiderfootplus scan example.com -p dossier   # gather everything (common ports)
spiderfootplus dossier last                  # print the profile
```

The HTML report is self-contained and mobile-friendly, with a dark mode and a
Print / PDF button. `-o pdf` renders that same report straight to a PDF through a
headless Chrome, Edge or Chromium — Edge ships with Windows, so this usually
works with no setup; set `SPIDERFOOTPLUS_CHROME` to a browser's path to choose one. If
no browser is found, the HTML is written instead so you can Print → Save as PDF.

## delete / prune / export / correlate

```sh
spiderfootplus delete <scan-id> [-y]           # -y skips the prompt
spiderfootplus prune --older-than 90d --dry-run   # list what would go
spiderfootplus prune --older-than 90d [-y]     # delete old scans, shrink the database
spiderfootplus export <scan-id> -o json|csv|gexf|sarif|xlsx [--out file]
spiderfootplus correlate <scan-id>             # re-run correlation rules
```

`prune` deletes scans created longer ago than `--older-than` (`90d`, `12h`,
`30d12h`) and then gives the freed space back to the disk. It keeps the newest
scan of each target whatever its age, so `diff` and `watch` always have a scan
to compare with; `--keep 3` keeps the newest three. A scan that has not ended
is never deleted. `--no-vacuum` skips shrinking the file (the space is reused
by later scans), and `--json` prints what was deleted. It works on the local
database, not with `--server`; a server prunes on a schedule with
[`retention_days`](../reference/configuration.md#settings).

`export` writes the scan as it reads it, so a scan with millions of events
exports in constant memory. `-o xlsx` is the exception: an Excel workbook
(a summary, the findings and the events, each on a sheet) is built whole,
needs `--out`, and holds the first million events of a larger scan.

## import

```sh
spiderfootplus import spiderfoot --list             # what the file holds; imports nothing
spiderfootplus import spiderfoot                    # every scan in ~/.spiderfoot/spiderfoot.db
spiderfootplus import spiderfoot old.db --keys      # the scans, and the saved API keys
spiderfootplus import spiderfoot --scan A1B2C3D4    # one scan, by SpiderFoot's ID or name
spiderfootplus import spiderfoot --keys --no-scans  # only the keys
```

`import spiderfoot` copies the scans of a SpiderFoot 4 database
(`spiderfoot.db`) into the local database. The file is only read, and
nothing is written beside it. Without a path it reads
`~/.spiderfoot/spiderfoot.db`, where SpiderFoot 4 keeps it. Stop SpiderFoot
first, so that its last scan is whole in the file.

Each scan keeps its name, target and times, the modules that found
something (not the longer list SpiderFoot enabled), and every
event: type, data, module, time, confidence, visibility, risk, the event it
came from, and its false-positive mark. The scans then show up in `scans`,
`show`, `tui`, `report`, `export`, `diff` and the web UI like any other.

What differs from the file:

- **Fewer events than rows.** SpiderFoot keeps one row for each module that
  found a thing; here an address found by two modules is one event. The
  command says how many repeated rows it merged.
- **Findings are worked out again**, by Spiderfootplus's correlation rules.
  SpiderFoot's own correlation results and its scan log are not copied.
- **A scan that never ended** (SpiderFoot was stopped while it ran) is
  imported as `ABORTED`.

A scan that was imported before is left alone, so the command can be run
again after SpiderFoot adds scans. Delete the imported copy first to import
a scan afresh.

`--keys` also copies the API keys saved in SpiderFoot's settings into the
[encrypted key store](#keyed-sources), each under its module's name without
`sfp_`. A module that already has a key here keeps it. Credentials in more
than one part (a client ID with a secret, say) are named and not copied; set
those with `keys set`. Keys are never printed, by `--list` either: it shows
which modules have one.

`--json` prints the result (or, with `--list`, the scans) as JSON. The
command writes to the local database and key store, so it does not work with
`--server`.

## try

Run one module against one event — handy for checking a module or an API key.

```sh
spiderfootplus try <module> <event-type> <data> [--target t]
# e.g.
spiderfootplus try crtsh DOMAIN_NAME example.com
```

## health

Check that each module's outside data source still answers. Every module that
depends on a third-party source is run on one known-good input (the probes
live in `crates/spiderfootplus-core/health_probes.yaml`) and graded:

| status | meaning |
| --- | --- |
| `ok` | the source answered (with data, where data is expected) |
| `degraded` | the module ran but noted its source was unavailable or rate-limited |
| `empty` | a known-good input returned nothing |
| `error` | the module returned an error |
| `timeout` | no answer within `--timeout` seconds (default 90) |
| `skipped` | the module needs a key you have not set |

```sh
spiderfootplus health                 # every probe, as a table
spiderfootplus health -m crtsh,whois  # just these modules
spiderfootplus health --json          # machine-readable
```

The exit code is 4 when any source is `empty`, `error` or `timeout`. Probes
only query data sources *about* public names (example.com, 1.1.1.1); modules
that contact a host directly are pointed at spiderfootplus.com, which the
project owns. A nightly workflow runs the same check and publishes the result
to the repository's `status` branch.

## Listings

```sh
spiderfootplus modules [-u use-case] [--json]   # available modules
spiderfootplus providers [-s status] [--free] [--category text] [--json]
spiderfootplus types [--json]                   # event-type taxonomy
spiderfootplus rules [--json]                   # correlation rules
spiderfootplus templates [--dir path] [--json]  # vulnerability templates
```

## init / config / serve / completions

```sh
spiderfootplus                        # no command: a short welcome with the first commands to run
spiderfootplus init [--force]         # first-run setup: starter config + readiness check + next steps
spiderfootplus config                 # which config file and database are in use, and the settings
spiderfootplus config --init          # just write a starter config file
spiderfootplus serve [-b addr] [--public-url url] [--no-auth] [--token t] [--new-token]
spiderfootplus mcp                    # run as an MCP server over stdio (for AI agents)
spiderfootplus doctor                 # check this machine's specs and suggest settings
spiderfootplus completions <shell>    # bash | zsh | fish | powershell | elvish
spiderfootplus feedback [bug|idea|question|security] [--print]
```

`feedback` opens the right GitHub page in your browser: the bug report form
(the default) with your version and platform already filled in, the feature
request form, Discussions, or the private security advisory form. It prints
the link too, and `--print` only prints it, for a machine without a browser.
Nothing is sent until you submit the form. The CLI and `serve` send no
telemetry, so this is how the maintainers hear what goes wrong.

`doctor` detects the OS, CPU cores and memory, judges how hard the machine can be
pushed (well suited / adequate / limited), and suggests a profile and a parallel
`-j` count to match. `init` prints the same one-line summary.

**System requirements.** Spiderfootplus is a single static binary over SQLite, so
it is light: it runs on ~1 core and 512 MB of RAM, needs only a few MB of disk for
the binary plus a small database that grows with scan history, and requires
outbound HTTPS for its data sources. Recommended for large or parallel scans:
2+ cores and 2 GB+ of RAM. Run `spiderfootplus doctor` to see where your machine lands.

`serve` runs the REST API and the web UI on one port (default `127.0.0.1:5001`).
From another machine, `--server http://host:5001 --token …` makes `scans`,
`show`, `report`, `dossier`, `summarize`, `events`, `export`, `diff`, `delete`,
`resume`, `scan` and `keys` use that server (see [conventions](conventions.md#against-a-server)).
It prints a **sign in** link (`http://127.0.0.1:5001/#token=…`): open it and
the browser keeps the token. The token is made on first start and kept in the
encrypted key store, so the browser stays signed in across restarts;
`--new-token` replaces it (signing everyone out), and `--token` or
`SPIDERFOOTPLUS_API_TOKEN` sets one yourself. The UI starts
scans (by use case or by picking modules), follows them live, and shows for each
scan the posture grade, findings with their rule and evidence, a searchable and
filterable event table with each event's provenance, a relationship graph
(filter by type, search, group repeated leaves, show only paths to risky events)
and the changes since an earlier scan of the same target. API keys set on the
Settings page go into the same encrypted key store as `spiderfootplus keys set`
and apply to the next scan without a restart. The UI is plain JavaScript
embedded in the binary; it loads nothing from the internet.

**Sharing a server.** The token `serve` prints is the server's own: it can do
everything, including making other tokens. For anyone else, make a **named
token** on the Settings page (or `POST /api/tokens`) and give it a role:

| Role | May |
| --- | --- |
| Read-only (the default) | look at scans, events and reports |
| Operator | also start, pause, stop and delete scans and mark false positives |
| Full access | also set API keys, change and run monitors, run health checks, push a scan to the Cloud |

No named token can make or revoke tokens. Each shows when it was last used, and
revoking one takes effect at once. `--no-auth` turns the token off and is only
allowed when the server listens on `127.0.0.1`, `::1` or `localhost`.
Settings also shows what the server runs with (version, database, proxy,
modules with keys, monitors, when the data sources were last checked:
`GET /api/server`). A health check, from the Health page or
`spiderfootplus health` on the same database, is kept across restarts.
Monitors keep a history of their runs, and **Send test alert** posts a signed
sample to the webhook so you can check it arrives.

**On a server.** `-b` (or `SPIDERFOOTPLUS_BIND`) is the address to listen on.
Without a port (`-b 0.0.0.0`) the port is the `PORT` environment variable,
which hosting platforms set, else 5001. `--public-url` (or
`SPIDERFOOTPLUS_PUBLIC_URL`) is the address people open when it is not the
one the server listens on, behind a reverse proxy or on a hosting platform;
it goes in the sign-in link and in the links monitor alerts carry. `GET
/healthz` answers `ok` without a token, for a platform's health check. When
the output is not a terminal, a token you set with `--token` or
`SPIDERFOOTPLUS_API_TOKEN` is not written to it; a token the server made
still is. The Docker image runs `serve` by default:
[Deploying to a server or the cloud](../guides/deploying.md).

`init` is the friendly way to start: it writes `spiderfootplus.yaml` to your
configuration folder (unless one exists; `--force` overwrites), checks the
database is writable and the modules load, and prints the first commands to
run. The file is found automatically from then on; see
[configuration](../reference/configuration.md).

## mcp — drive Spiderfootplus from an AI agent

`spiderfootplus mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io)
server on stdin/stdout, so an agent (Claude, Cursor, VS Code, Codex or any MCP
client) can run scans and work through the results.

**Set it up.** `spiderfootplus mcp config` prints the exact snippet for each
client, with the full path to the binary filled in; name one to print only it:

```sh
spiderfootplus mcp config claude-code      # prints: claude mcp add spiderfootplus -- /path/to/spiderfootplus mcp
spiderfootplus mcp config claude-desktop   # JSON for claude_desktop_config.json
spiderfootplus mcp config cursor           # or vscode, codex
```

**Tools.**

| Tool | What it does |
| --- | --- |
| `scan` | Scan a target with a profile. Waits up to `wait_secs` (default 240), then returns the scan id if it is still running |
| `scan_status` | Events so far and the busiest modules while running; grade and findings once done |
| `stop_scan` | Stop a scan this session started; what it found is kept and graded |
| `list_scans` | Stored scans, optionally filtered by target |
| `findings` | Graded findings, worst first and numbered, optionally above a severity |
| `explain_finding` | One finding: what the rule checks, why it matters, and its evidence with where each piece came from |
| `events` | The event types a scan found, or the events of a type or containing some text, paged |
| `diff` | What changed since the previous scan of the same target (or any earlier scan) |
| `report` | The full report, Markdown or JSON |
| `modules`, `profiles` | What can run |

Tools carry annotations (read-only or not, open-world or not), and the scan and
findings tools also return structured JSON beside the text.

**Long scans.** Requests run concurrently, so a running scan never blocks other
calls. A `scan` call sends progress notifications when the client asks for
them, and cancelling the call stops the scan. When the client disconnects,
the scans it started are stopped and keep a final status.

**Resources and prompts.** Each stored scan's report
(`spiderfootplus://scans/{scan}/report`, Markdown) and findings
(`spiderfootplus://scans/{scan}/findings`, JSON) can be attached as context,
where `{scan}` is `last`, a short id or a target. Three prompts package common
work: `assess_attack_surface`, `whats_changed` and `triage_findings`.

It shares the same `spiderfootplus.yaml` / `SPIDERFOOTPLUS_DATABASE` as the CLI, so scans
started by an agent show up in `spiderfootplus scans` and vice versa. All logging stays
on stderr; stdout carries only the protocol.

## Deeper modules

Three modules go beyond surface mapping.

**`secret_scan` — exposed credentials in web assets.** Part of the `web` profile.
As the crawler finds JavaScript bundles, `.env`/config files and inline scripts,
this scans them for credentials the site has left reachable — AWS, Google, Stripe,
Slack, GitHub/GitLab, npm, SendGrid and OpenAI/Anthropic keys, private-key blocks,
JWTs, and high-entropy `key=value` secrets. It is defensive: it reports *that* a
secret is exposed so you can rotate it, with a redacted preview only (`AKIAIOSF…redacted`).
It never tries the credential against the provider and never prints the whole value.

Publishable / public keys (Stripe `pk_`, Mapbox `pk.`, PostHog `phc_`, and values
prefixed `pub_` / `public-` / `publishable`) are *meant* to live in the browser, so
the generic high-entropy check skips them — no false alarm for a key that is public
by design. Add your own public prefixes with
`--set secret_scan.publickeys=mysite_,widget-`.

It also scans **public code repositories** found during the scan — when
`code_host_recon` turns up a user's GitHub repos, `secret_scan` lists each repo's
files and checks the ones that tend to carry secrets (`.env`, config, source), so a
key committed to a public repo is caught too. A GitHub token raises the listing
rate limit: `spiderfootplus keys set secret_scan`.

```sh
spiderfootplus scan example.com -p web          # secret_scan runs as part of web
spiderfootplus scan example.com -m http_probe,site_map,secret_scan
spiderfootplus scan someuser --as username -u investigate -m code_host_recon,secret_scan   # repos → secrets
```

**`cors_check` — permissive CORS policies.** Part of the `web` profile. Sends a
probe `Origin` header to each host and flags servers that reflect an arbitrary
origin (or trust `null`), which lets any website read their responses — rated HIGH
when credentials are also allowed, since that exposes authenticated responses. It
only reads the reply; it changes nothing.

**`waf_detect` — WAF / CDN / edge-layer detection.** Runs in `standard`, `dossier`
and `full`. Reads the response headers `http_probe` already collected (no extra
traffic) and fingerprints the security/edge layer in front of each host — Cloudflare,
Akamai, CloudFront, Fastly, Imperva Incapsula, Sucuri, F5 BIG-IP, FortiWeb, Barracuda,
ModSecurity, Azure Front Door and more — from signature headers and cookies (`cf-ray`,
`x-iinfo`, `x-amz-cf-id`, `incap_ses`, …). Each match is emitted as `WAF_DETECTED`. It
is intel, not a finding (a WAF in front is a good thing): it explains uniform probe
results and signals that the real origin is hidden — the lead-in to origin discovery:

```sh
spiderfootplus scan example.com                      # waf_detect runs in standard
spiderfootplus scan example.com -m http_probe,waf_detect
```

**`favicon_hash` — favicon fingerprint for cross-host pivoting.** Runs in `standard`,
`dossier` and `full`. Fetches `/favicon.ico` for each host and computes its hash using
the exact convention the big internet-scan search engines index by (MIME-base64 of the
raw icon bytes, then a signed 32-bit MurmurHash3), emitted as `FAVICON_HASH`. The same
icon is usually served everywhere a team deploys, so that number links otherwise-unrelated
hosts: take it to a `http.favicon.hash:<n>` (Shodan) or `icon_hash="<n>"` (FOFA) search
and it pulls back the real origin hiding behind a CDN, staging panels and scattered org
assets — the natural follow-up to `waf_detect`. One GET of a public resource, read-only:

```sh
spiderfootplus scan example.com                      # favicon_hash runs in standard
spiderfootplus scan example.com -m http_probe,favicon_hash
```

**`js_endpoints` — hidden endpoints in JavaScript.** Part of the `web` profile.
Modern apps bake their backend routes into the JS bundle; this extracts URLs and
API paths (`/api/v2/...`, base URLs, admin paths) from every script, resolves them
against the site, and feeds them back in as links — so the probing, exposure and
secret checks then cover endpoints a plain crawl would never reach. Static assets
and template literals are filtered out.

It mines both the site's **live** scripts and its **archived** ones. Build systems
rename their bundles on every deploy, so a script that shipped months ago is usually
gone from the site today — but its archived copy still holds the routes the app
exposed then. When the archive discovery (`archive_urls`) turns up historical
JavaScript, `js_endpoints` fetches each archived bundle's original bytes from the
web archive and mines it too, recovering endpoints the current site no longer
serves. Each archived script is one web-archive request, fetched one at a time (the web
archive is slow), so the count is capped low by default (15) to keep scans quick.
Raise it for a deeper dig, turn the pass off, or lower it:
`--set js_endpoints.maxhistoric=80`, `--set js_endpoints.historic=false`.

**`sourcemap_scan` — exposed JavaScript source maps.** Runs in `standard`, `dossier`
and `full`. A minified bundle hides the source — but if its `.map` file is left
reachable, the whole original tree comes back: internal paths, comments, developer
names, API routes, and sometimes secrets stripped from the shipped bundle. For each
script it reads the bytes (cached — if `js_endpoints` already fetched them, no new
request), follows the `sourceMappingURL` pointer (comment or `SourceMap:` header) or
optionally guesses the conventional `<script>.js.map`, fetches the map and confirms
it is a real source map before reporting it as a finding (`VULNERABILITY_CVE_LOW`,
with the count of source files it reconstructs). Read-only:

```sh
spiderfootplus scan example.com                      # sourcemap_scan runs in standard
spiderfootplus scan example.com -m http_probe,js_endpoints,sourcemap_scan
spiderfootplus scan example.com -m http_probe,sourcemap_scan --set sourcemap_scan.probe_convention=false
```

**`takeover_check` — possible subdomain takeovers.** Part of the `web` profile.
For each host it checks whether the response is a third-party service's
"unclaimed resource" page (GitHub Pages, S3, Heroku, Shopify, Fastly, Pantheon,
Tumblr, Bitbucket, Ghost, Surge, Readme.io, WordPress.com). A match means the
host's DNS still points at a service that no longer serves it — a dangling record
an attacker could claim. It reports the risk; it never claims anything.

```sh
spiderfootplus scan example.com -p web          # takeover_check runs as part of web
```

**`email_harvest` — e-mail addresses published on the site.** Part of the `web`
profile. Reads the target's pages (contact pages, footers, `mailto:` links) and
collects the e-mail addresses on them: addresses on the target's own domain become
`EMAILADDR` (or `EMAILADDR_GENERIC` for role inboxes like `info@`/`support@`),
addresses on other domains become `AFFILIATE_EMAILADDR`. It un-obfuscates the common
`name [at] domain [dot] com` trick and filters out placeholders and asset
references. This complements the registrant e-mail (whois) and the security.txt
contact (well_known) with what's actually on the live site.

```sh
spiderfootplus scan example.com -p web          # email_harvest runs as part of web
spiderfootplus scan example.com -m http_probe,site_map,email_harvest
```

**`geoip` — where the target is hosted.** Part of the `passive` profile. Looks up
each of the target's IP addresses against a public geolocation service and records
the country, region and city (`GEOINFO`) and the coordinates (`PHYSICAL_COORDINATES`).
Private, loopback and reserved addresses are skipped. The default provider is free
and needs no key; point `api_base` at another provider and set `api_key` if yours
requires one:

```sh
spiderfootplus scan example.com -p passive        # geoip runs as part of passive
spiderfootplus scan example.com -m dns_resolve,geoip
spiderfootplus keys set geoip                      # only if you switch to a keyed provider
```

**`email_security` — spoofable-domain check.** Part of the `passive` profile. Reads
the SPF and DMARC records `dns_records` already pulled and judges whether they
actually stop forged mail. A permissive SPF (`+all`, `?all`, or no `all` mechanism)
or a DMARC left on monitor-only (`p=none`, or no `p=` tag) means the domain can be
spoofed — reported as a finding (`VULNERABILITY_CVE_MEDIUM` / `VULNERABILITY_CVE_LOW`).
A strict SPF (`~all` / `-all`) and an enforcing DMARC (`p=quarantine` / `p=reject`)
stay silent. It makes no network calls of its own — pure analysis of records in hand:

```sh
spiderfootplus scan example.com -p passive            # email_security runs as part of passive
spiderfootplus scan example.com -m dns_records,email_security
```

**`mail_security` — modern mail-auth surface.** Part of the `standard` / `dossier` /
`full` profiles. Goes beyond the SPF/DMARC posture `email_security` grades and checks
the things that decide whether mail *to* the domain is protected and whether its SPF
even works. It counts SPF DNS-lookup mechanisms **recursively through includes** — RFC
7208 caps a record at 10, and over the limit the record is a permerror receivers ignore
entirely (`VULNERABILITY_CVE_MEDIUM`). It checks **MTA-STS**: missing, or present but
not enforcing (`mode: testing`/`none`), leaves inbound mail open to TLS downgrade
(`VULNERABILITY_CVE_LOW`). It also discovers **TLS-RPT**, **BIMI** and common **DKIM
selectors** and records them as `DNS_TEXT` intel. Only DNS plus one HTTPS GET to the
`mta-sts.` policy host — never the target's own servers:

```sh
spiderfootplus scan example.com                        # mail_security runs in standard
spiderfootplus scan example.com -m dns_records,mail_security
spiderfootplus scan example.com -m mail_security --set mail_security.dkim_selectors=k2,sig2
```

**`exposed_files` — sensitive files left reachable.** Part of the `web` profile. Probes
each web host for high-signal exposures — an open `.git/config` (whole source tree
recoverable), a `.env` with live secrets, SQL dumps (`backup.sql`, `dump.sql`), config
backups (`config.php.bak`, `wp-config.php.bak`), AWS credentials, `.htpasswd`,
`docker-compose.yml`, `phpinfo.php`, `.DS_Store` and more. Every probe carries a
**content signature**, so a `200` only counts when the body actually looks like that
file — single-page apps and custom-200 error pages don't trigger it. It flags each hit
as a graded finding (`VULNERABILITY_CVE_HIGH` / `MEDIUM` / `LOW`) plus an `EXPOSED_FILE`
event. Read-only: it does a plain GET and never downloads beyond the response.

```sh
spiderfootplus scan example.com -p web          # exposed_files runs as part of web
spiderfootplus scan example.com -m http_probe,exposed_files
```

**`passive_dns` — historical subdomains and addresses.** Part of the `passive`
profile (also `standard`, `dossier`, `full`). The native resolver and certificate
logs only show what a name resolves to *now*; `passive_dns` pulls **historical**
records from public aggregators (HackerTarget host search + Mnemonic PassiveDNS,
both keyless) — subdomains and IPs that appeared at any point in the past, including
ones since taken down. Each discovered host and IP is emitted like any other, so the
rest of the scan (resolve, probe, per-IP intel) fans out over them automatically.
No key; point `hackertarget_url`/`mnemonic_url` at a keyed source to extend:

```sh
spiderfootplus scan example.com -p passive          # passive_dns runs as part of passive
spiderfootplus scan example.com -m passive_dns,dns_resolve,http_probe
```

**`cert_intel` — certificate-transparency intelligence.** Runs in `standard`, `dossier`
and `full`. Every certificate a public CA issues is logged forever in public CT logs, and
attackers mine those logs as a free map of an organisation's estate. `cert_intel` reads
the same logs for the defender and extracts the *signal*, not just the host list:

- **Internal / sensitive hostname disclosure** — a host named `vpn.`, `jenkins.`,
  `staging.`, `erp.`, `payroll.` and the like announces that service to the whole
  internet. Each is raised as a `VULNERABILITY_CVE_LOW` finding so you can decide whether
  it should really be internet-reachable. The check runs on CT-sourced hosts **and on
  every in-scope host the rest of the scan discovers**, so an ERP or VPN box is flagged
  even when the CT source is unavailable. Matching is on whole hostname labels, so false
  positives are rare (`developer` is not `dev`).
- **Freshly-issued certificates** (`SSL_CERTIFICATE_ISSUED`) — a cert minted within
  `recent_days` (default 30) marks new infrastructure going live. Paired with
  `spiderfootplus watch`, a certificate that appears between two runs is an early warning that
  something new just got stood up.
- **Discovery** — every in-scope hostname is emitted as `INTERNET_NAME`, so the rest of
  the scan fans out onto it (including hosts that live in CT but were never linked
  anywhere). Subdomain *enumeration* is also done by the other certificate-log and
  passive-DNS modules; this one adds the intelligence layer on top.

Keyless, fully passive — it reads a public log, never touches the target:

```sh
spiderfootplus scan example.com                      # cert_intel runs in standard
spiderfootplus watch example.com --every 1d          # new certs/subdomains appear in each diff
```

**`related_domains` — sibling domains by shared hosting.** Runs in `standard`, `dossier`
and `full`. Once the scan knows the target's IPs, a reverse-IP lookup names the *other*
domains served from the same address — sibling sites, staging/marketing properties and
co-located org infrastructure that forward discovery never links back. Each is emitted
as `INTERNET_NAME`/`AFFILIATE_INTERNET_NAME` and fans out through the rest of the scan.
Signal control: an address whose reverse-IP set is larger than `max_shared` (default 40)
is treated as shared-hosting/CDN noise and skipped, so only plausibly-dedicated hosts are
expanded. Keyless, passive — a public reverse-IP dataset, never a request to the target:

```sh
spiderfootplus scan example.com                      # related_domains runs in standard
spiderfootplus scan example.com -m dns_resolve,related_domains
spiderfootplus scan example.com -m dns_resolve,related_domains --set related_domains.max_shared=100
```

**`cloud_ranges` — cloud-hosting provider and region for each IP.** Part of the
`passive` profile (also `standard`, `dossier`, `full`). Fetches the **live, keyless**
published IP-range feeds for AWS and Google Cloud and tags each IP with its provider
and region — `PROVIDER_HOSTING` "AWS (eu-west-1)", "GCP (us-central1)". This
complements the bundled CDN-edge detection (Cloudflare/Fastly) by covering the cloud
*hosting* providers, so you can tell org-owned space from shared cloud infrastructure.
The feeds are fetched once and cached; matching is then local (no per-IP cost). Point
`aws_url`/`gcp_url` at other feeds (e.g. Azure) to extend it:

```sh
spiderfootplus scan example.com -p passive          # cloud_ranges runs as part of passive
spiderfootplus scan example.com -m dns_resolve,cloud_ranges
```

**`asn_map` — BGP autonomous system and netblock for each IP.** Part of the `passive`
profile (also `standard`, `dossier`, `full`). Where `ip_owner` reads the registry
(RDAP) owner, `asn_map` reads the **routing** view from the keyless RIPEstat API: for
each public IP it reports the origin **AS** (`BGP_AS_MEMBER`), the **AS holder**
(`BGP_AS_OWNER`), and the exact **announced prefix** (`NETBLOCK_MEMBER`). With
`--set asn_map.expand_prefixes=true` it also emits *every other prefix that AS
announces* — expanding a self-hosting org from one IP to its whole netblock footprint
(capped, and off by default because a cloud/CDN AS announces thousands that don't
belong to the target). Fully passive, no key:

```sh
spiderfootplus scan example.com -p passive                        # asn_map runs as part of passive
spiderfootplus scan example.com -m dns_resolve,asn_map
spiderfootplus scan example.com -m dns_resolve,asn_map --set asn_map.expand_prefixes=true
```

**`ptr_sweep` — reverse-DNS names for IPs and their netblocks.** Part of the `standard`
/ `dossier` / `full` profiles. Forward DNS and certificate logs find the names a target
advertises; **reverse DNS (PTR)** often finds more — management hosts, mail gateways,
staging boxes and co-located services. For every IP the scan turns up it reports the
PTR name(s), and for every netblock those IPs belong to (`NETBLOCK_MEMBER`, from
`asn_map`/`ip_owner`) it runs a **bounded reverse sweep** of the whole block. Each name
is emitted as `INTERNET_NAME` (on-target) or `AFFILIATE_INTERNET_NAME` and fans out
through the rest of the scan. Fully passive — only reverse-DNS queries to public
resolvers, never a packet to the target. Sweeps are capped (IPv4 blocks up to
`max_hosts` addresses; IPv6 blocks are never swept) and public-IP only:

```sh
spiderfootplus scan example.com                                    # ptr_sweep runs in standard
spiderfootplus scan example.com -m dns_resolve,asn_map,ptr_sweep
spiderfootplus scan example.com -m dns_resolve,asn_map,ptr_sweep --set ptr_sweep.max_hosts=1024
spiderfootplus scan example.com -m dns_resolve,ptr_sweep --set ptr_sweep.sweep_netblocks=false  # PTR of the IPs only
```

**`internetdb` — per-IP intelligence from internet-scan data.** Part of the `passive`
profile (also `standard`, `dossier`, `full`). For every resolved public IP it queries
the free, keyless Shodan InternetDB and reports what a mass internet scan already
knows: **open ports** (`TCP_PORT_OPEN`, with no scanning of your own), **software**
(CPEs re-emitted as `SOFTWARE_USED`, so they also flow into `cve_lookup`), **reverse
hostnames**, and **known CVEs** on the host — each graded against CISA KEV
(actively-exploited ⇒ HIGH, otherwise MEDIUM). Hosts flagged `compromised`/`malware`/
`botnet` etc. raise a finding. Fully passive, no key, no account; private/reserved
IPs are skipped. CDN edge addresses (Cloudflare, Fastly…) are skipped too by default
(`skip_cdn`, on): their ports, software and CVEs belong to the CDN's shared
infrastructure, not to the target, so reporting them is noise — set `skip_cdn: false`
to include them anyway.

```sh
spiderfootplus scan example.com -p passive          # internetdb runs as part of passive
spiderfootplus scan example.com -m dns_resolve,internetdb
```

**`ip_noise` — internet background-noise context for each IP.** Runs in `investigate`
(and `dossier` / `full`). A large share of the "attacker" IPs a scan turns up are just
the internet's constant background scanning. For each public IP it asks a public
noise database what the IP *is*: a **known benign service / scanner** (RIOT) →
`IP_NOISE_CONTEXT` so later stages can discount it as noise, or a host **classified as
a malicious internet scanner** → a finding (`VULNERABILITY_CVE_MEDIUM` + `MALICIOUS_IPADDR`),
because if it is one of *your own* IPs it is likely compromised or abused. Passive — one
lookup per IP, never a packet to the target. Keyed (free community tier; the weekly quota
is small, so it opts out with no key, runs only in deeper scans, and caps lookups):

```sh
spiderfootplus keys set ip_noise                                   # set the free community key
spiderfootplus scan example.com -u investigate                     # ip_noise runs in investigate/dossier/full
spiderfootplus scan example.com -m dns_resolve,ip_noise --set ip_noise.max_ips=25
```

**`cve_lookup` — known CVEs for detected software versions.** Runs in `standard`,
`dossier` and `full`. When `tech_detect` or a server banner reveals a product *and
version* (e.g. `nginx 1.18.0`, `Apache/2.4.41`), it maps that to a CPE, queries the
National Vulnerability Database for matching CVEs, and enriches each one with **CISA
KEV** (is it being actively exploited?) and **FIRST EPSS** (how likely is it to be?).
A CVE on the KEV list is never reported below HIGH, however low its CVSS — actively
exploited beats theoretical severity. Software without a version (CDN/library names)
is skipped. All data sources are free and need no key; an optional NVD key only
raises the request rate. Detect-only — it never probes the target for the flaw:

```sh
spiderfootplus scan example.com -p dossier                 # cve_lookup runs in dossier/full
spiderfootplus scan example.com -m tech_detect,cve_lookup
spiderfootplus keys set cve_lookup                          # optional NVD key for a higher rate
```

**`tls_health` — certificate problems as findings.** Runs wherever `tls_cert` runs
(`quick`, `web`, `standard`, `dossier`, `full`). `tls_cert` fetches the certificate
and records expiry, hostname mismatch and the raw subject/issuer as informational
events; `tls_health` reads those and promotes the real problems to graded findings:
an **expired** certificate (HIGH), one **about to expire** (MEDIUM within 7 days,
otherwise LOW), one that **does not cover the hostname** (MEDIUM), or a **self-signed**
certificate (MEDIUM). It makes no network calls of its own — pure analysis of what
`tls_cert` already collected, so it adds no scan time:

```sh
spiderfootplus scan example.com -p quick          # tls_health runs alongside tls_cert
spiderfootplus scan example.com -m tls_cert,tls_health
```

**`tls_posture` — TLS protocol posture.** Runs in `standard`, `dossier` and `full`.
Where `tls_cert`/`tls_health` judge the certificate, this judges the *protocol* the
server negotiates: it handshakes a modern client against port 443 and reports whether
the server speaks **TLS 1.3** and **TLS 1.2**. A server with an open 443 that negotiates
**neither** is serving only legacy TLS (1.0/1.1) or a non-standard service — flagged
`VULNERABILITY_CVE_MEDIUM`; one that tops out at **TLS 1.2 with no 1.3** is a low posture
gap. Read-only handshakes, no data sent:

```sh
spiderfootplus scan example.com                    # tls_posture runs in standard
spiderfootplus scan example.com -m dns_resolve,tls_posture
```

**`dns_posture` — DNS security posture (zone transfer, DNSSEC, CAA).** Runs in
`standard`, `dossier` and `full`. Its headline check is a **zone-transfer (AXFR)
attempt** against each authoritative name server — if one hands out the whole zone to an
anonymous client, every host and sub-domain in it is exposed at once (`VULNERABILITY_CVE_HIGH`).
It also reports **DNSSEC** (signed zone or not) and **CAA** (which CAs may issue certs),
flagging their absence as low posture gaps. Only standard DNS queries plus one zone-transfer
request to the domain's *own* name servers:

```sh
spiderfootplus scan example.com                    # dns_posture runs in standard
spiderfootplus scan example.com -m dns_posture
spiderfootplus scan example.com -m dns_posture --set dns_posture.try_axfr=false
```

**`cookie_security` — weak cookie flags as findings.** Runs wherever cookies are
seen (`quick`, `web`, `standard`, `dossier`, `full`). `http_probe` and
`security_headers` record each Set-Cookie's name and attributes (value stripped);
`cookie_security` reads those and flags the classic weaknesses: a cookie without
**Secure** (can be sent over plain HTTP, MEDIUM), a **session** cookie without
**HttpOnly** (readable by JavaScript — token theft via XSS, MEDIUM), and a cookie
without **SameSite** (CSRF exposure, LOW). Analytics-style cookies are not nagged
about HttpOnly. No network calls of its own — pure analysis:

```sh
spiderfootplus scan example.com -p quick          # cookie_security runs alongside http_probe
spiderfootplus scan example.com -m http_probe,security_headers,cookie_security
```

**`cloud_buckets` — exposed cloud storage.** Part of the `web` profile. Guesses
likely S3 and Google Cloud Storage bucket names from the domain (common suffixes
like `-assets`, `-backup`, `-uploads`, `-prod`), probes each, and reports the ones
that exist — flagging any that are **open to the Internet** (listable) as a finding.
It only reads HTTP status; it never downloads or enumerates objects. Because names
are guessed, hits are rated LOW and should be verified as actually belonging to the
target.

```sh
spiderfootplus scan example.com -p web          # cloud_buckets runs as part of web
spiderfootplus scan example.com -m cloud_buckets
```

**`reputation` — blocklist / threat-intel check.** Part of the `passive` profile.
Checks the domain, every discovered host and every IP (IPv4 and IPv6) against public threat feeds —
known-malware URLs, phishing URLs, malware command-and-control IPs, and spam /
hijacked netblocks — and flags any match (`MALICIOUS_INTERNET_NAME`,
`MALICIOUS_IPADDR`, `BLACKLISTED_IPADDR`, plus a finding). A clean target produces
nothing, which is the expected result and does not lower scan confidence. Feeds are
fetched once per scan and every feed URL is configurable, so a source that moves or
goes down can be swapped and a feed that fails just degrades:

```sh
spiderfootplus scan example.com -p passive        # reputation runs as part of passive
spiderfootplus scan example.com -m dns_resolve,ip_owner,reputation
spiderfootplus scan example.com -m reputation --set reputation.phishing_feed=https://my/own/feed.txt
```

**`web_analytics` — tracking IDs that link a target's sites.** Part of the `web`
profile. Reads the target's pages and pulls out the analytics / advertising
identifiers embedded in them — Google Analytics (`UA-…`, GA4 `G-…`), Tag Manager
(`GTM-…`), AdSense (`ca-pub-…`), Facebook Pixel, Yandex Metrica, Hotjar, PostHog
(`phc_…`), Microsoft Clarity, LinkedIn Insight and Plausible — as `WEB_ANALYTICS_ID`.
It reads both HTML pages and the site's JavaScript bundles, because modern
frameworks bake the keys into client-side JS rather than the page source. The same
ID almost always appears on every property one owner runs, so a shared ID is a
strong link between otherwise-unrelated domains: feed these IDs into a
reverse-lookup to pivot to the owner's wider footprint.

```sh
spiderfootplus scan example.com -p web          # web_analytics runs as part of web
spiderfootplus scan example.com -m http_probe,site_map,web_analytics
```

**`typosquat` — look-alike / impersonation domains.** Part of the `passive`
profile (and the `footprint`/`all` use cases). Generates the domains an attacker
would register to impersonate the target — character typos, doubled and dropped
letters, adjacent-key slips, homoglyphs (`o`→`0`, `l`→`1`, `rn`↔`m`), hyphenations,
and the same name under other TLDs — then resolves each over public DNS and reports
the ones that are **registered** as `SIMILARDOMAIN`. It only does DNS lookups; it
never touches the look-alike's servers. Turn on `unregistered` to also list names
that are free to defensively register.

```sh
spiderfootplus scan example.com -p passive                       # includes typosquat
spiderfootplus scan example.com -m typosquat --set typosquat.unregistered=true
spiderfootplus scan example.com -m typosquat --set typosquat.tlds=com,net,org,io,co
```

**`code_host_recon` — public code-host footprint for a username.** Given a username
target (or any username found during a scan), it collects what GitHub and GitLab
expose publicly: profile details, email addresses from public commit activity,
published SSH keys and repositories. A token lifts GitHub's anonymous rate limit:

```sh
spiderfootplus keys set code_host_recon      # a GitHub token (optional but recommended)
spiderfootplus scan someusername --as username -u investigate -m code_host_recon
```

**`breach` — e-mail addresses in known data breaches.** For each e-mail the scan
finds, checks Have I Been Pwned and reports the breaches it appears in
(`EMAILADDR_COMPROMISED`); an address in two or more breaches is raised as a finding.
Needs an HIBP API key (the breach endpoint is paid); without one it skips itself
rather than failing the scan. It only reads breach membership — never passwords or
breach contents.

```sh
spiderfootplus keys set breach               # Have I Been Pwned API key
spiderfootplus scan example.com -m email_harvest,breach   # harvest emails, then check them
```

**`infostealer` — domain exposure in infostealer logs.** Runs in `standard`, `dossier`
and `full`. Credential-stealing malware (RedLine, Lumma, Raccoon, Vidar, StealC…) dumps
everything a victim's browser holds into logs that get traded and leaked. This asks a
public infostealer-log index whether the domain's own **employees** or its **users**
appear in those logs — a class of exposure certificate/DNS/port recon can never see,
and one of the most direct precursors to a breach (an infected employee machine hands
an attacker live, valid credentials). Employee infections are graded higher
(`VULNERABILITY_CVE_HIGH`) than user/customer ones (`MEDIUM`), with counts, last-seen
dates and malware families; the raw exposure is also recorded as `DOMAIN_INFECTED_MACHINES`.
It also checks individual **email addresses** (`EMAILADDR`) the scan discovers: an
address found in the logs is recorded as `EMAILADDR_COMPROMISED` and raised as a
finding (HIGH when corporate-service credentials were stolen, otherwise MEDIUM), with
log count and last-seen date — so a harvested employee inbox is tied directly to its
infostealer exposure. Keyless, read-only — one public-API lookup per domain or address,
never a request to the target, and only counts/dates/family names are surfaced, never a
credential:

```sh
spiderfootplus scan example.com              # infostealer runs in standard
spiderfootplus scan example.com -m dns_resolve,infostealer
```

**`gravatar` — email-to-identity enrichment.** Gravatar keys a public profile to the
md5 of a lowercased email, so any address the scan discovers can be looked up with no
key and no request to the target. A hit turns a bare inbox into a real identity:
`HUMAN_NAME`, the person's linked social accounts (`ACCOUNT_EXTERNAL_OWNED` +
`SOCIAL_MEDIA`) and their stated `GEOINFO`. Passive, enrichment only — most addresses
have no Gravatar, and a miss is silent:

```sh
spiderfootplus scan example.com              # gravatar enriches harvested addresses
spiderfootplus scan example.com -m email_harvest,gravatar
```

**`account_hunt` — public accounts for a person's username.** A personal email carries a
likely handle in its local part (`jane.doe@corp.com` → `jane.doe`); this checks that
handle against major public platforms (code hosts, package registries, dev communities)
and reports the profiles that exist as `ACCOUNT_EXTERNAL_OWNED` / `SOCIAL_MEDIA`, turning
a bare address into a person's cross-platform footprint. Only personal addresses are used
— role inboxes arrive as `EMAILADDR_GENERIC` and are never looked up. Detection is
self-calibrating: for each site it also probes a known-nonexistent control handle, and a
hit counts only when the site genuinely distinguishes a missing user, so soft-404 sites
never produce false positives. Because it fans out to many external sites it runs only in
the heavier `investigate`/`dossier`/`full` profiles, never in a standard footprint, and
never touches the target itself:

```sh
spiderfootplus scan example.com -p dossier          # account_hunt runs in investigate profiles
spiderfootplus scan example.com -m email_harvest,account_hunt
```

**`port_scan` — connect scan, or SYN scan on Linux.** By default each port is tried
with an ordinary connection, which needs no privileges and works everywhere. On Linux,
`method=syn` sends the first packet of the handshake itself and reads the answer
(SYN-ACK: open; RST: closed) without ever completing a connection, then connects only to
the ports it found open to read their banners (`banner=false` skips that). A large range
(`ports=full`) is much cheaper this way. It needs root or the `CAP_NET_RAW` capability,
and like the connect scan it does not go through `--proxy` (`--strict` leaves the module
out). Where a SYN scan cannot run, the connect scan is used and the log says so:

```sh
sudo spiderfootplus scan example.com -m dns_resolve,port_scan --set port_scan.method=syn
# or, once, instead of sudo:
sudo setcap cap_net_raw+ep "$(command -v spiderfootplus)"
```

`rate` (2000 by default) limits packets per second, `timeout_ms` is how long to wait for
answers, and `retries` sends again to ports that stayed silent.

**`service_fingerprint` — product/version from open-port banners.** `port_scan` already
grabs a raw banner from each open TCP port; this reads that banner (nothing new is sent
to the target) and names the product and version behind it — OpenSSH, vsftpd, Exim,
nginx, Redis, MariaDB, MySQL and more. The result is emitted as `SOFTWARE_USED`, so it
flows straight into `cve_lookup`: a bare SSH or mail banner becomes a concrete,
version-checked CVE surface. Purely passive classification; a banner it can name but
can't pin a version for is left alone (no CVE value without a version):

```sh
spiderfootplus scan example.com              # rides standard/footprint after port_scan
spiderfootplus scan example.com -m port_scan,service_fingerprint,cve_lookup
```

**`cms_detect` — CMS/technology fingerprinting via whatcms.org.** Enriches native
`tech_detect` with a large external signature set (CMS, framework, language, server)
plus any social profiles the service knows. Needs an API key; without one it skips
itself rather than failing the scan.

```sh
spiderfootplus keys set cms_detect           # whatcms.org API key
spiderfootplus scan example.com -m cms_detect
```

## Keyed sources

Thirteen native modules read a third-party service. Twelve of them use **your own
API key** and skip themselves when none is set, so a scan without keys runs
as before; `urlscan` needs no key. All thirteen are passive: they ask the service
about the target and never contact the target, and their requests go through
the configured proxy.

| Module | Source | What it asks | What it reports |
| --- | --- | --- | --- |
| `shodan` | Shodan | the host record of each address; the domain's DNS data | open TCP and UDP ports, software with versions, operating system, reverse names, CVEs graded by CVSS score, subdomains |
| `virustotal` | VirusTotal API v3 | the domain's subdomains; the engines' verdict on each host and address | subdomains, `MALICIOUS_INTERNET_NAME`, `MALICIOUS_IPADDR` |
| `securitytrails` | SecurityTrails | the domain's subdomains, current and historic | subdomains |
| `alienvault` | AlienVault OTX | passive DNS for the domain; the reputation of each address | subdomains, `MALICIOUS_IPADDR` |
| `abuseipdb` | AbuseIPDB | abuse reports against each address, IPv4 and IPv6 | `MALICIOUS_IPADDR` |
| `censys` | Censys Platform API | the host record of each address, IPv4 and IPv6 | open TCP and UDP ports, the banner each service sent (`TCP_PORT_OPEN_BANNER`), software with versions, operating system |
| `greynoise` | GreyNoise (full IP lookup, paid key) | what GreyNoise's sensors saw each IPv4 address do | `MALICIOUS_IPADDR` with the tags, CVEs tried, actor and last day seen; `IP_NOISE_CONTEXT` for benign scanners and known business services |
| `ipinfo` | IPinfo (Lite by default; `plan = core` with a paid token) | where each address is and whose network it is on | `GEOINFO`, `BGP_AS_MEMBER`, `BGP_AS_OWNER` |
| `hunter` | Hunter | e-mail addresses published for the domain | `EMAILADDR`, `EMAILADDR_GENERIC`, `HUMAN_NAME` |
| `projectdiscovery` | ProjectDiscovery Chaos | the domain's subdomains | subdomains |
| `leakix` | LeakIX | the domain's subdomains | subdomains |
| `fullhunt` | FullHunt | the domain's subdomains | subdomains |
| `urlscan` | urlscan.io | pages on the domain that people submitted for scanning | subdomains |

```sh
spiderfootplus keys set shodan                  # prompts for the key; stored encrypted
SPIDERFOOTPLUS_API_KEY_VIRUSTOTAL=... spiderfootplus scan example.com    # or from the environment
spiderfootplus try shodan IP_ADDRESS 1.1.1.1    # one module on one input
spiderfootplus health -m shodan,virustotal      # do the keys work?
spiderfootplus providers --free                 # which sources have a free plan
```

They run in the `standard`, `passive`, `dossier` and `full` profiles. The key
is named after the module, and the legacy module of the same source
(`sfp_shodan`) reads the same key.

Things to know:

- **Quotas are yours.** Each module asks once per domain or address and caps
  what it asks (`max_ips`, `max_lookups`, `max_pages`, `max_results`). Change
  a cap with `--set`, for example `--set hunter.max_pages=1`.
- **`virustotal` is slow on a free key.** The public API allows four requests
  a minute, so requests are spaced 15.5 seconds apart and a scan makes at most
  40 of them. With a premium key: `--set virustotal.delay_ms=0 --set
  virustotal.max_lookups=500`. A host or address is reported when at least
  three engines flag it (`min_engines`).
- **`shodan` infers most CVEs** from the version a service announces. Each
  finding says whether Shodan verified it; a patched build that keeps its
  version string is listed anyway. The subdomain lookup costs one Shodan query
  credit per domain; a key without credits is refused there (the module logs
  it) and still gets host records. Turn it off with `--set
  shodan.subdomains=false`.
- **`abuseipdb` and `alienvault` skip CDN edge addresses**, where a bad
  reputation belongs to some other tenant. `abuseipdb` reports an address at
  an abuse confidence score of 50 or more (`min_score`), `alienvault` at an
  OTX threat score of 2 or more (`min_threat_score`).
- **`hunter` spends one search credit per page** of results: ten addresses a
  page on the free plan (`page_size`), three pages at most (`max_pages`).
- **`urlscan` takes host names only.** The pages people submit carry links
  with session tokens and reset codes; none of those URLs becomes an event.
- **Private addresses are never sent** to any of these services.
- **A refused key, a used-up quota or an outage is an error** recorded
  against the module, shown in the scan's module health, never read as
  "nothing found". The key itself is never printed, logged or stored with the
  scan.
