# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- The web UI, its tab icon and the HTML reports carry the new OSINTverse mark.

## [0.15.0] - 2026-12-14

### Added
- Named API tokens have a role. Between read-only and full access there is
  now **operator**: it can start, pause, stop and delete scans and mark
  false positives, but not set API keys, change or run monitors, run health
  checks or push a scan to the Cloud. Choose it on the Settings page or
  with `POST /api/tokens {"name": ..., "role": "operator"}`. Tokens made
  before this keep what they could do, `read_only` is still accepted and
  returned, and `GET /api/server` names an operator's token as `operator`.
  Both SDKs take the role (`create_token(name, role="operator")`,
  `createToken(name, "operator")`).
- `spiderfootplus import spiderfoot [spiderfoot.db]` brings stored scans over
  from SpiderFoot: each scan's events, the links between them, their times
  and the false-positive marks. Findings are worked out again by the rules
  here. `--keys` also stores the API keys SpiderFoot had saved, without
  overwriting a key already stored; `--list` shows what the file holds.
  SpiderFoot's file is only read.
- Docs: a guide for moving from SpiderFoot, a page comparing the two, and
  the benchmark repeated on three targets.
- Deploying the server is one step. The Docker image starts the web UI and
  API when it is given no command, and keeps everything in `/data`: the
  scan database, the API keys and the sign-in token. `compose.yaml` runs it
  on a machine of your own, with HTTPS from Caddy under `--profile https`;
  `render.yaml` is a Render Blueprint (with a Deploy to Render button),
  `fly.toml` a Fly.io app, and `railway.json` Railway's settings for a
  deploy of this repository. See
  [Deploying to a server or the cloud](docs/guides/deploying.md).
- `serve` listens where a hosting platform expects. `--bind` can also be set
  as `SPIDERFOOTPLUS_BIND`, and an address without a port (`0.0.0.0`) takes
  the port from the `PORT` variable, else 5001. `--public-url`
  (`SPIDERFOOTPLUS_PUBLIC_URL`) is the address people open when it differs
  from the one the server listens on; it goes in the sign-in link and in
  the links monitor alerts carry. On Render, Railway and Fly.io it is read
  from the platform.
- `GET /healthz` answers `ok` without a token, for a platform's or a load
  balancer's health check. It says nothing about the server.
- `SPIDERFOOTPLUS_CONFIG_DIR` names the folder of the key store, saved
  profiles and per-user config file. The Docker image sets it to
  `/data/config`, so API keys set on the Settings page and the sign-in
  token survive a new container.

### Changed
- The Docker image runs `serve` by default; with no command it used to
  print the help. A command given to it runs as before (`docker run …
  scan example.com`). The container starts as root only to see who owns
  `/data`, then runs as that owner: the unprivileged user (10001) as
  before for a Docker volume or no volume, your own user for a folder
  mounted from the host, root for a volume that belongs to root, which is
  what most hosting platforms attach. It never changes who owns a file;
  `docker run --user 10001:10001` skips the step. The images no longer
  declare `VOLUME /data`: mount one yourself, or the data goes with the
  container.
- When its output is not a terminal, `serve` does not write a token set
  with `--token` or `SPIDERFOOTPLUS_API_TOKEN` to it, so the token stays
  out of a platform's logs. A token the server made is still printed.
- A `SPIDERFOOTPLUS_*` variable set to nothing is treated as not set.
  Before, an empty `SPIDERFOOTPLUS_DATABASE` or `SPIDERFOOTPLUS_PROXY`
  replaced the setting with an empty one, and an empty
  `SPIDERFOOTPLUS_API_KEY_<MODULE>` counted as a key.

### Fixed
- `scan` and `resume` on a terminal: a module's set-up warning ("skipped:
  no API key set") could print as the scan started, where the live panel
  then drew over it. It now waits with the other log lines and is shown
  once the panel is gone.
- A sign-in token with characters such as `+`, `/` or `=` (the secrets a
  hosting platform generates are base64) was refused on a scan's live
  stream, so a running scan's page did not update, and the sign-in link
  could carry it wrongly. The stream reads the token the way the browser
  encodes it, and the link encodes it.
- An empty `SPIDERFOOTPLUS_API_TOKEN` started the server with an empty
  token. It now means no token was given, so one is made; the API never
  accepts an empty token; and a token shorter than 16 characters on an
  address other machines can reach gets a warning.

## [0.14.0] - 2026-12-14

### Added
- Templates can read certificates. An `ssl` entry applies its matchers and
  extractors to the certificate `tls_cert` fetched from a host: the parts
  `subject`, `issuer`, `not_after` and `serial`, or all of them. No
  connection is opened for it. `SSL_CERTIFICATE_RAW` gained a last line,
  `host:`, naming the host and port the certificate was served on.
- Three more sources are native modules that use your own key, so they no
  longer need the Python bridge. `censys` reads the Censys Platform API's
  host record for each address: open TCP and UDP ports, the banner each
  service sent, software with versions and the operating system, without
  sending the target a packet. `greynoise` asks GreyNoise's full IP lookup
  (a paid key) what its sensors saw each address do, and reports an
  address classified malicious or suspicious with its tags, the CVEs it
  tried and the day it was last seen. `ipinfo` reports the country and
  network of each address from IPinfo's free Lite lookup, or the city,
  region and kind of address with `plan = core` and a paid token. Each
  skips itself without a key (`spiderfootplus keys set <module>`). Their
  answers were written from the services' documentation and have not been
  checked against a live key; `spiderfootplus health` does that with yours.
- Templates can read port banners. A `tcp` entry applies its matchers and
  extractors to what an open port said when the port scan connected to it
  (`TCP_PORT_OPEN_BANNER`), on the ports it names or on any port. Nothing
  is sent to the port and no connection is opened for it, so `--strict`
  and `--proxy` are unaffected; an entry that would send data is refused.
  `template_scan` now also watches `TCP_PORT_OPEN_BANNER`. With only the
  built-in templates, which have no `tcp` entries, it does nothing more
  than before.

## [0.13.0] - 2026-12-13

### Added
- `spiderfootplus tui`: a full-screen terminal interface over the same
  scans as the CLI and the web UI. The scan list with each scan's grade; a
  scan followed as it runs; findings with the rule's meaning and the events
  behind each one; events by type, with a text filter and each event's
  chain back to the target; module health with log lines; what changed
  since the previous scan of the target. `n` starts a scan from a profile,
  `p` and `s` pause and stop it, `f` marks a false positive and works the
  findings out again. With `--server` it reads a server's scans, read-only.
  `NO_COLOR` is respected; from a pipe it stops with an error and names the
  commands to use instead. See `docs/guides/tui.md`.
- Templates can ask DNS questions. A `dns` entry asks for one record type
  (A, AAAA, CNAME, MX, NS, TXT, SOA, PTR, CAA, SRV) at the host or a name
  under it, and its matchers and extractors read the answer (`answer`,
  `rcode`). `template_scan` asks them once for each host name a scan finds,
  through the shared resolver; a question no server answered never fires.
  `dns` templates of a public set are imported.
- `json` extractors in templates: paths into a JSON answer (`.a.b`,
  `.items[0]`, `.items[].name`, `.a | .b`). A filter that is more than a
  path is refused when the template is read. Public templates that use
  them are imported.
- `cert_intel` reads Cert Spotter when crt.sh does not answer, and says in
  the scan which source the certificates came from. New options
  `fallback_base` and `fallback_pages`. When neither source answers, the
  scan says certificate intelligence was skipped instead of failing
  silently.
- `udp_probe`: asks the common UDP services (DNS, NTP, NetBIOS, SNMP, SSDP,
  SIP, mDNS, memcached) one question of their own protocol and reports the
  ones that answer, with what they said (`UDP_PORT_OPEN`,
  `UDP_PORT_OPEN_INFO`). It only reads, opens its own sockets (so
  `--strict` drops it) and is not in the passive profile. 85 native
  modules, producing 148 of the 187 event types.
- Correlation rule `udp_service_exposed`: a local-network UDP service
  (memcached, SNMP with the community "public", NetBIOS, SSDP, mDNS)
  answers from the Internet. 50 rules.
- `reputation` also checks what is near the target: affiliated and
  co-hosted names, affiliates' addresses, the netblocks the target owns or
  sits in, and the network (AS) that announces them, against the same
  feeds plus the Spamhaus ASN-DROP list (`asn_feed`). Only a listing of
  something the target owns is a finding; the rest is reported under its
  own event types. `ip_blocklists` checks affiliates' addresses too.
- `archive_urls` reads the archived copy of the pages most likely to have
  held a form (`inspect_pages`, 25 by default) and reports the forms,
  sign-in pages, uploads, Flash, Java applets and site software it finds
  there.

### Changed
- `template_scan` also watches `INTERNET_NAME`, for the templates' `dns`
  questions. With only the built-in templates, which ask none, it does
  nothing more than before.
- A data source that answers HTTP 401 or 403 is reported as having refused
  the request (it needs a key it was not given, or it does not serve this
  address or automated clients), instead of a bare status code.

### Fixed
- The nightly module-health workflow failed at its publishing step since
  2026-12-07, because the report it had just written blocked the switch to
  the `status` branch. The report is moved out of the working tree first.

## [0.12.0] - 2026-12-06

### Added
- Six native modules. `file_meta` reads the properties of PDF and Office
  documents on the target's site (author, software and version, dates).
  `junk_files` looks for backup copies left beside server-side files
  (`login.php.bak`). `cohost` lists the other sites on the target's
  addresses. `stopforumspam` reports email and IP addresses listed for
  spam. `app_store` finds the target's iOS apps. `wikipedia_edits` lists
  the articles edited from the target's addresses. 84 native modules,
  producing 132 of the 187 event types.
- `site_map` reports the documents a site links to, whether each page uses
  scripts, Flash or Java applets, and the outside hosts its scripts are
  loaded from. `archive_urls` reports documents the site once served.
- `ip_anonymity` flags addresses on a public list of open proxies.
- `whois` reports the registrar and dates of look-alike and co-hosted
  domains (not their contacts).
- Scans of a netblock, an ASN, a phone number, a person's name or a bitcoin
  address now find something with the default build. `netblock_hosts` turns
  an ASN into the prefixes it announces and a netblock into its addresses
  (all of a small block; the ones with a reverse-DNS name in a larger one),
  `phone_info` gives a number's country (and carrier and line type with your
  numverify key), `name_pivot` finds accounts carrying the name and the
  handles it would use, and `crypto_address` reports a bitcoin or ethereum
  balance.
- Ten more native modules: `content_extract` (phone numbers, company names,
  cryptocurrency addresses, IBANs, masked card numbers, internal addresses
  and error messages in the target's pages), `dns_srv`, `ip_anonymity` (Tor
  exit nodes, VPN ranges), `ip_blocklists` (four public blocklists and five
  DNS blocklists), `email_check` (disposable and undeliverable addresses,
  PGP keys), `duckduckgo`, `darkweb_search` (mentions in the Ahmia index of
  Tor sites; the pages themselves are not fetched), `gleif` (legal entity
  identifier and registered address of a company) and `similar_crossref`
  (a look-alike domain whose page names the target). 78 native modules,
  producing 116 of the 187 event types (was 88).
- `account_hunt` checks a username against the WhatsMyName list of several
  hundred sites, downloaded at run time, as well as its built-in ones
  (`account_hunt.max_sites`, `account_hunt.skip_categories`).
- Two correlation rules: `dns_zone_transfer_possible` and
  `strong_similardomain_crossref`. 49 rules.
- A Docker image with the legacy Python modules loaded:
  `ghcr.io/spiderfootplus/spiderfootplus:legacy`.
- Four legacy modules whose services still work are back: `sfp_dnsdb`,
  `sfp_abusix`, `sfp_reversewhois` and `sfp_h1nobbdde`. 209 legacy modules.
- An event can be marked as a false positive, in the event's panel in the
  web UI or with `PUT /api/scans/{id}/false-positives`. The event is kept,
  and the findings and the grade are worked out again without it and without
  everything that was found from it.
- `POST /api/scans` takes `options`, module settings for that scan only, and
  the web UI's new-scan form has "Options for this scan". An API key is not
  accepted there. Resuming the scan uses the same options.
- Excel export: `spiderfootplus export <scan> -o xlsx --out scan.xlsx`,
  `?format=xlsx` in the API and an Excel button in the web UI. The workbook
  has a summary, the findings and the events.
- Both SDKs: `mark_false_positives` / `markFalsePositives`, and `options`
  when starting a scan.

### Changed
- A scan is refused when none of its modules can start from the target (a
  phone number given to DNS modules only, say) instead of running and
  reporting grade A with nothing found.
- The `event` table has a new `false_positive` column; an existing database
  is updated when it is first opened.

## [0.11.0] - 2026-12-06

### Added
- SYN ("half-open") port scanning on Linux: `--set port_scan.method=syn`.
  It sends the first packet of each connection itself and reads the answer,
  so a large port range takes far fewer resources than the connect scan,
  and connects only to the ports found open, for their banners. It needs
  root or the `CAP_NET_RAW` capability and never goes through a proxy
  (`--strict` leaves `port_scan` out, as before). Where it cannot run
  (Windows, macOS, no privilege) the connect scan is used and the log says
  so. The connect scan stays the default.
- Scans can be stored in PostgreSQL instead of a SQLite file: set `database`
  (or `SPIDERFOOTPLUS_DATABASE`) to a `postgres://user:password@host/name`
  URL. Every command, the API and the MCP server work the same on both. The
  password is never printed: `config`, `serve` and error messages show `***`
  in its place. See "Where scans are stored" in the configuration reference.
- `scan --max-time 30m` (or `max_scan_secs` in the configuration,
  `SPIDERFOOTPLUS_MAX_TIME` in the environment) stops a scan at a time limit
  and keeps what it found. The scan ends as `ABORTED`, its findings are
  worked out as usual, and `resume` continues it.
- A module that works on one event for longer than `handler_timeout_secs`
  (30 minutes by default; 0 turns the limit off) is abandoned and logged as
  an error, and the scan goes on. Before, one stuck module kept a scan
  running for good.
- `queue_memory_mb` (256 by default) limits the memory held by events that
  wait for a module. Past it, events wait in the database and are read back
  when their turn comes. The scan log says how many did.
- `spiderfootplus prune --older-than 90d` deletes old scans and gives the
  disk space back. It keeps the newest scan of each target (`--keep N` for
  more) and any scan that has not ended; `--dry-run` lists what would go.
- `retention_days` (`SPIDERFOOTPLUS_RETENTION_DAYS`) makes `serve` delete
  scans older than that on its own, with the same rules.
- `GET /api/scans` takes `limit` and `offset` and reports the number of scans
  in `X-Total-Count`; `GET /api/scans/{id}/events` takes `after=<event id>` to
  continue from the last event of the page before, which stays fast deep into
  a large scan. Both SDKs have the new parameters.

- Ten native modules for third-party data sources, so these no longer need
  the Python bridge: `shodan` (ports, software, operating system and CVEs
  graded by CVSS score for each address, and subdomains), `virustotal`
  (subdomains, and hosts and addresses its engines flag as malicious),
  `securitytrails`, `projectdiscovery`, `leakix` and `fullhunt`
  (subdomains), `alienvault` (OTX passive DNS and address threat scores),
  `abuseipdb` (abuse reports, IPv4 and IPv6), `hunter` (e-mail addresses
  and their owners) and `urlscan` (host names from submitted pages; no key
  needed). Nine use your own API key (`spiderfootplus keys set <module>`,
  the same key the legacy module of that source reads) and skip themselves
  without one. They run in the `standard`, `passive`, `dossier` and `full`
  profiles and each has a `health` probe. A refused key, a used-up quota
  or an outage is reported as a module error, and the key is never printed.
  See "Keyed sources" in the CLI reference.
- Templates can do more of what public template sets use: expression
  matchers (`type: dsl`, as in `status_code == 200 && contains(body, "x")`
  or `compare_versions(version, "< 2.4.7")`), requests written out in full
  (`raw`), `variables`, the placeholders `{{Hostname}}`, `{{Host}}`,
  `{{Port}}`, `{{Scheme}}`, `{{Path}}` and `{{RootURL}}`, `size` matchers,
  words written as hex, a header as a matcher's `part` (`part: location`),
  and `kval` and `dsl` extractors. A value one request extracts can be used
  by the next, and matchers can compare the answers to several requests
  (`body_1`, `status_code_2`). A finding names the matchers that passed.
  See "Write a vulnerability template".
- `templates --dir` lists each file it leaves out, with the reason.
- IPv6 addresses are followed where IPv4 addresses were: `geoip` locates
  them, `internetdb` reports their open ports, software and known CVEs,
  `reputation` checks them against the malware list and the Spamhaus IPv6
  netblock list (new option `reputation.spam_netblock_feed_v6`),
  `origin_discovery` tests them as origin candidates, and `scandb_pivot`
  emits the IPv6 addresses a provider returns as `IPV6_ADDRESS`. `ip_noise`
  and `related_domains` stay IPv4 only: their sources have no IPv6 data.
- `scripts/benchmark/bench.py` runs the SpiderFoot comparison on a list of
  targets and writes the tables: time, hostnames, addresses, events and
  errors per tool, and what only one of them found. It also runs
  Spiderfootplus alone. See "SpiderFoot and Spiderfootplus" in the docs.

### Fixed
- An open port on an IPv6 address is written `[2001:db8::1]:443`.
  `port_scan` wrote `2001:db8::1:443`, which cannot be told from an address.
- `dns_brute` reports the IPv6 addresses of a sub-domain it finds as well as
  the IPv4 ones. For a host with both, it reported only IPv4.
- `origin_discovery` no longer probes a private, loopback or link-local
  address. A hostname that resolved to one made the scanner send requests
  into its own network.
- Every module that asks an outside source about an address now uses the
  same rule for "public": carrier-grade NAT, IPv6 unique-local, link-local
  and documentation ranges, and private IPv4 addresses written as IPv6
  (`::ffff:10.0.0.1`), are never sent out. Several modules had a weaker
  rule of their own.
- `--set template_scan.templatedir=DIR` runs the templates in `DIR` on top
  of the bundled set. The option was documented but never read, so a
  directory of your own templates was silently ignored. A template with the
  id of a bundled one now replaces it; a directory that does not exist or
  holds nothing usable stops the module with the reason.
- A template's `redirects` setting is honoured. It was read and ignored, and
  every request followed redirects. Redirects are now followed only with
  `redirects: true`, the default of the public format; the bundled templates
  set it and behave as before.
- `{{Hostname}}` in a template is the host and port. It was replaced with
  the whole base URL.
- A scan whose process was killed, or whose machine went down, no longer
  stays `RUNNING` for ever. A running scan now records that it is alive every
  few seconds; the next command that opens the database closes a scan that
  has been silent for 90 seconds as `ABORTED`, works out its findings from
  what it had collected, and `resume` continues it. Before, `resume` refused
  such a scan as "still running".
- `resume` refuses a scan that another process is still running, instead of
  starting a second run of it.
- `serve` stops its running scans on Ctrl+C or SIGTERM (`docker stop`) and
  waits for them to store what they have, so they are left stopped and
  resumable.
- A scan that cannot write its events (a full or failing disk) retries, then
  ends as `FAILED` with the reason in its log. Before, the events were
  dropped with a warning and the scan still ended as `FINISHED`.
- A panic inside the engine ends the scan as `FAILED` instead of leaving it
  `RUNNING`.
- Resuming a scan no longer loads all of its events into memory first.
- Exports are written as the scan is read (`export`, `scan --out`, and
  `GET /api/scans/{id}/export`), so exporting a large scan no longer holds
  all of it in memory. The API export of an unknown scan is now a 404.
- Deleting a scan also deletes its log and its saved options, which used to
  stay in the database. Rows left by earlier deletions are removed on upgrade.
- The MCP server and `summarize` read only the events they show, instead of
  every event of the scan.
- `GET /api/scans/{id}/events`, `/summary`, `/logs`, `/correlations` and
  `/grade` answer 404 for a scan that does not exist. Before, they answered
  with an empty list, and the grade of a missing scan was an A.
- The `adminer-login-exposed`, `phpmyadmin-panel` and `swagger-api-docs`
  templates no longer fire on a site whose error page repeats the requested
  path. They now look for the markup of the page itself.
- `GET /api/scans/{id}` reports a paused scan as `PAUSED`. It said
  `RUNNING`, while the scan list said `PAUSED`.
- The web UI's scan list loads the newest 100 scans and offers the older
  ones, instead of loading every scan on each refresh.
- A domain written with its root dot (`example.com.`) is accepted as a
  target.
- The GEXF export of a scan whose data holds control characters (a binary
  service banner, for instance) is valid XML; they are written as U+FFFD.

### Security
- The debug log line for a retried request no longer includes the query
  string, where some services (Shodan, FOFA) take the API key.
- CSV exports no longer hand a spreadsheet a formula. Event data comes from
  the systems that were scanned, so a page title or banner starting with
  `=`, `@`, `+` or `-` could run as a formula when the export was opened in
  a spreadsheet. Such cells now start with an apostrophe, which makes them
  text. Signed numbers and phone numbers are left as they are.

### Changed
- A template the engine cannot run in full is refused with the reason
  instead of loading and checking nothing: an unknown field, a regular
  expression or expression that does not compile, a matcher with nothing to
  match, a placeholder nothing fills in. A matcher on a `part` the answer
  does not have no longer falls back to the body; it does not pass.
- Templates only observe: a method other than `GET`, `HEAD`, `OPTIONS` or
  `POST` is refused, and so is a request to a host other than the scan
  target. The importer also refuses templates a public set marks as
  intrusive or names after an attack (`intrusive`, `dos`, `fuzz`,
  `default-login`, `rce`, `sqli`, `xss`, `lfi`, ...), and it now reads the
  structure of a template instead of looking for words in its text.
- A finding from a template shows at most five values per extractor and 120
  characters of each.
- A legacy module whose native port is loaded (`sfp_shodan` beside
  `shodan`; also `sfp_certspotter`, `sfp_gravatar` and `sfp_whois`, whose
  native modules already existed) is no longer picked by a use case, a
  profile or dependency resolution, so one key is not spent twice on the
  same source. It still runs when named with `-m`.
- The `passive` profile includes the keyed sources above.
- YAML (the configuration, correlation rules, profiles, fingerprints and
  templates) is read with `serde-saphyr` in place of `serde_yaml`, which is
  no longer maintained. Files load as before; the wording of an error in a
  file is different, and still names the line.
- The DNS library is `hickory-resolver` 0.26, built without DNS over TLS,
  which the scanner never used. That takes an old TLS stack out of the
  binary.
- The `cargo-deny` check passes again. The two upstream advisories that
  cannot be fixed on Rust 1.89 are listed in `deny.toml`, each with the
  reason it does not affect the scanner; the 21 others that were listed went
  away with the DNS library's old TLS stack.
- The release workflow publishes the crates one at a time and skips a version
  that is already on crates.io, so a failed release job can be run again.

## [0.10.0] - 2026-12-05

### Changed
- The project's home is now the `spiderfootplus` organization:
  <https://github.com/spiderfootplus/spiderfootplus>, starting with a fresh
  history. Links, the install scripts' default download repo, the GitHub
  Action reference and the Docker image name
  (`ghcr.io/spiderfootplus/spiderfootplus`) now use it. Releases up to 0.9.0
  were published from the earlier repository.
- The `spiderfootplus-cli` package is now called `spiderfootplus`, so
  `cargo install spiderfootplus` installs the command. Build with
  `-p spiderfootplus`.

### Added
- Package managers: `brew install spiderfootplus/tap/spiderfootplus`,
  `scoop install spiderfootplus/spiderfootplus` (after
  `scoop bucket add spiderfootplus https://github.com/spiderfootplus/scoop-bucket`)
  and `cargo install spiderfootplus`. Each release updates them.
- The Python and TypeScript SDKs are published as `spiderfootplus-client` on
  PyPI and npm.

### Removed
- The Better Spider compatibility names. The `bspider` command, `BSPIDER_*`
  environment variables, a `better-spider.db` database and a `better-spider`
  configuration folder are no longer picked up, and the install scripts no
  longer accept `bspider-*` archives or add a `bspider` alias. Rename an old
  `better-spider.db` to `spiderfootplus.db`, move the `better-spider` config
  folder to `spiderfootplus` (to keep saved API keys and profiles), and use
  `SPIDERFOOTPLUS_*` variables.

## [0.9.0] - 2026-12-04

### Added
- `spiderfootplus feedback [bug|idea|question|security]` opens the GitHub bug
  report form with your version and platform filled in, the feature request
  form, Discussions, or the private security advisory form. It prints the
  link too (`--print` only prints it). Nothing is sent until you submit.
  `--help` and the welcome screen point to it.
- `spiderfootplus` with no command prints a short welcome with the first
  commands to run, instead of a usage error.
- `scan --as <kind>` and `watch --as <kind>` read a target as a username,
  person's name or any other kind, and the `kind:value` form does the same
  anywhere a target is typed (`username:jsmith`, `name:Jane Doe`), including
  the API and MCP. Before, usernames and names needed literal quote marks,
  which PowerShell strips. A target that is not recognised says what it
  probably is and how to mark it.
- `GET /api/targets/classify?q=` (`classify` in the SDKs) says how a target
  would be read. The web UI's
  New scan page uses it to show the kind as you type, with a "Read as" choice,
  examples, and a word for someone with no scans yet.
- `cloud login` signs in through the browser: it prints a code, opens
  spiderfootplus.com, and receives a token once you approve there. `--paste`
  keeps the old way for machines without a browser; it is also used when the
  site does not offer browser sign-in.
- `serve` prints a sign-in link (`…/#token=…`) that signs the browser in, and
  keeps its token in the key store so the browser stays signed in across
  restarts. `--new-token` replaces it.
- After a scan, modules skipped for want of an API key are named, with the
  `keys set` command to add one. `modules --needs-key` lists the modules that
  take a key, their data source, and which have one.
- `--server` works for `scans`, `show`, `report`, `dossier`, `summarize`,
  `events`, `export`, `diff`, `delete`, `resume` and `keys`: they use the server's scans
  and keys instead of this machine's. Before, only `scan` and `modules` did,
  and the others quietly read the local database. `correlate` says it runs
  where the database is, and `try`, `health` and `cloud` say they use this
  machine when `--server` is typed.
- `--json` on `show`, `types`, `rules`, `templates`, `profiles list`,
  `keys list`, `cloud list` and `cloud whoami`; `scan --json` and
  `report --json` are short for `-o json`.
- Each command's `--help` ends with examples, and the options every command
  takes are listed under "Global options". The CLI conventions page lists the
  exit codes and what goes to stdout and stderr.
- Web UI: "Copy CLI command" on the scan page copies the `spiderfootplus scan`
  command that repeats the scan; if the browser blocks the clipboard, the
  command is shown selected to copy by hand.
- Web UI: "Scan again" on a finished, stopped or failed scan starts a new scan
  of the same target with the same modules.
- Web UI: the events and findings filters are kept in the page address, so a
  filtered view can be bookmarked or shared, and Back and Forward step through
  filter changes.
- Web UI: a "Skip to content" link, and a screen-reader status line that
  announces when a scan starts, finishes, fails or is stopped, and when the
  connection to the server is lost or restored.
- Web UI: the graph has a text summary of its nodes and links by type, a "Show
  as list" view that shows the same graph as a table, and keyboard controls to
  pan, zoom and fit.
- Named API tokens for `serve`, read-only unless you say otherwise: a
  read-only token can look at scans, events and reports but not start,
  change or delete anything. They are made and revoked with the server's own
  token (`/api/tokens`) and show when they were last used.
- `GET /api/server`: what the server runs with (version, database, proxy
  with any password hidden, modules with keys, scans, monitors, tokens, when
  the data sources were last checked).
- Monitors keep a history of their runs (`GET /api/monitors/{id}/runs`) and
  can send a signed test alert to their webhook
  (`POST /api/monitors/{id}/test`).
- Health checks are kept in the database, so the last one, and when it ran,
  survives a restart; `spiderfootplus health` on the same database counts too.
- The Python and TypeScript SDKs cover all of these: `server`, `tokens`,
  `create_token` / `createToken`, `delete_token` / `deleteToken`,
  `monitor_runs` / `monitorRuns` and `test_monitor` / `testMonitor`.
- Web UI: a read-only token gets a "Read-only" badge in the header and no
  write actions (new scan, stop, delete, scan again, keys, monitor changes,
  token management); each place says why.
- Web UI: Settings → Server shows the version and uptime, address, whether a
  token is required, database, proxy, modules with keys, scans, monitors,
  tokens and when the data sources were last checked.
- Web UI: Settings → Access tokens lets the server's own token make (read-only
  by default), list and revoke named tokens; a new token is shown once, with
  copy and how to use it.
- Web UI: monitors have a run history, a "Test alert" button and an Edit
  dialog for name, schedule, webhook, signing secret, alert level and enabled.
- Web UI: Data source health says when the sources were last checked.
- `GET /api/server` returns `caller` (`admin`, `full`, `read_only` or `open`);
  both SDKs include it.

### Changed
- The config file is found without `-c`: `./spiderfootplus.yaml`, else the one
  `init` now writes to your configuration folder. `config` says which file is
  in use.
- Scans are stored in one database in your data folder
  (`SPIDERFOOTPLUS_DATA_DIR`, else e.g. `~/.local/share/spiderfootplus`), so
  every folder sees the same scans. A `spiderfootplus.db` already in the
  current folder keeps being used. The Docker image keeps it in `/data`.
- The starter config no longer sets the database path, the legacy-modules
  folder (which warned on every command in a standard build) or module
  overrides; they are commented examples, so it changes no default.
- `keys set` checks the module takes a key (`--force` stores it anyway),
  refuses the store's own names such as `cloud`, and warns when the key is
  typed on the command line. The Cloud token no longer shows in `keys list`
  or counts as an API key.
- `-q` leaves out the banner, the live panel, the summary, the OPSEC note and
  the hints, so only errors and results (findings and the one-line result)
  remain.
- The live panel shows how many of the scan's modules have found something
  (`7/22 modules`), and keeps room for all of them, so a scan of more than 22
  modules no longer pushes the panel out of shape.
- Log messages written while the live panel was drawing are printed after it
  (the first ten, and how many more) instead of being dropped.
- `--legacy` is hidden from `--help` in builds without legacy-module support.
- `cloud login` says so when the account already has as many CLI tokens as it
  may, and keeps waiting while you revoke one.
- Web UI: the event details panel and all dialogs move keyboard focus inside,
  keep Tab within them, close with Escape and return focus to where it was.
- Web UI: every search box, menu and icon button has an accessible name, and
  the scan list is no longer read out on every refresh.
- Web UI: the reduced-motion setting now also stops spinners, the progress
  bar, transitions and the graph animation.
- Web UI: large and running scans stay responsive: the Events view and the
  graph update while a scan runs without a reload, the graph only redraws when
  something changes and never in a hidden tab, and a graph of tens of
  thousands of events opens almost at once.
- The Cloud guide says what the site's administrators see now: targets masked
  unless revealed (each reveal is logged), and that they can suspend an account.

### Deprecated
- `report -b` (use `--brief`) and `providers -f` (use `--free`): elsewhere
  `-b` is `serve --bind` and `-f` is `scan --targets-file`. They still work,
  with a note, and will be removed in a later release.

### Fixed
- Resuming a scan of a username or person's name failed ("cannot parse stored
  target"), and a monitor on one failed from its second run: names and
  usernames are now read back with their kind.
- Web UI: a stored API key's hint showed as `â€¢â€¢â€¢â€¢abcd` instead of
  `••••abcd`.
- Web UI: a scan that was stopping froze on "stopping" and offered Delete and
  Save to account, which the server refuses until the scan ends. The page now
  keeps updating until the scan has ended, and shows those buttons only then.
- Web UI: when the live event stream dropped, the Overview kept saying
  "streaming". It now reconnects (1 s, 2 s, 4 s … up to 15 s apart) and says
  "reconnecting…" meanwhile.
- Web UI: removing a data-source key asks for confirmation first.
- `-o` takes only the formats each command supports; a typo such as `-o jsn`
  is now an error listing them, instead of falling back to the default.
- A `-c` / `SPIDERFOOTPLUS_CONFIG` path that does not exist is now an error
  (except for `init` and `config --init`, which create it), instead of
  silently running with the defaults. A config file that does not parse names
  the file.
- `scan --push` exits with an error when an upload fails (the scan is still
  stored locally) and prints the `cloud push` command to retry; it used to
  exit 0.
- Docs: the quick start's `export` example used flags that fail, and said
  `-m` adds dependencies (it does not); `-f` is `--targets-file` or `--free`,
  not `--format`; the Cloud guide now says what the site's administrators can
  see.
- A closed pipe (`spiderfootplus events last | head`) ends the command
  quietly on Windows too, instead of with a panic.
- On Windows consoles that do not interpret ANSI escape codes by themselves,
  colours and the live panel showed as raw codes. The CLI now turns them on,
  and prints plain text where it cannot.
- `keys rm sfp_shodan` removes the `shodan` key, as `keys set sfp_shodan`
  stores it.
- Web UI: faint text and error messages now meet the WCAG AA contrast ratio in
  both themes.
- A monitor whose scan could not start tried again every 30 seconds; it now
  waits for its next interval, and the failure shows in its history.

### Security
- `serve --no-auth` is refused unless the server listens on 127.0.0.1, ::1 or
  localhost.
- The API token is compared in constant time, and a token in the URL
  (`?token=`) is only accepted by the live event stream, which a browser's
  EventSource cannot send a header to. Anywhere else a token in a URL ends up
  in logs and browser history.

## [0.8.0] - 2026-12-04

### Added
- A much richer MCP server (`spiderfootplus mcp`). New tools: `scan_status`,
  `stop_scan`, `explain_finding` (a finding's rule, meaning and evidence),
  `events` (the raw data, by type or text), `diff` (what changed since the last
  scan) and `profiles`. `findings` are numbered and filter by severity,
  `list_scans` filters by target, and the scan and findings tools return
  structured JSON. Scan reports and findings are MCP resources, and three
  prompts (`assess_attack_surface`, `whats_changed`, `triage_findings`)
  package common work. `spiderfootplus mcp config [client]` prints the setup
  snippet for Claude Code, Claude Desktop, Cursor, VS Code and Codex.
- Per-module statistics for every scan (events handled, errors, time spent,
  slowest handler): `GET /api/scans/{id}/stats`, live while the scan runs, and
  in the CLI's module health.
- The live event stream sends a `resync` frame when a client falls behind,
  and the web UI then reloads, instead of silently missing events.
- `cargo test --release -p spiderfootplus-core --test bench -- --ignored --nocapture`
  runs the engine, correlation and storage benchmarks.
- SARIF 2.1.0 export (`export -o sarif`, `scan --out findings.sarif`): each
  finding is a SARIF result with its rule, description, link, severity
  (`security-severity` for GitHub) and a stable fingerprint, for GitHub code
  scanning and other SARIF tools.
- `scan --fail-on critical|high|medium|low|info` exits with code 5 when a
  finding of that severity or worse turns up, to gate CI pipelines.
- The repository is a GitHub Action (`uses: osintambition/spiderfootplus@…`):
  installs a release, scans, writes SARIF, fails per `fail-on`, and reports
  the grade in the job summary. Guide: `docs/guides/ci.md`.
- `spiderfootplus summarize`: a plain-language executive brief of a scan
  (posture, what to fix first and why, the exposed surface, next steps),
  written by Claude with your own Anthropic API key. Opt-in; `--dry-run`
  shows exactly what would be sent. See `docs/guides/summarize.md`.
- Python and TypeScript SDKs for the REST API (`sdks/python`,
  `sdks/typescript`): a method for every route, plus `wait`, paged event
  iteration and the live event stream. No runtime dependencies. CI checks
  that every route in `openapi.yaml` has a method in both. See
  `docs/guides/sdks.md`.

### Changed
- MCP: requests run concurrently, so a running scan no longer blocks other
  calls. `scan` sends progress notifications, stops its scan when the call is
  cancelled, and returns the scan id after `wait_secs` (default 240) instead
  of running into client time-outs. Scans an agent started are stopped
  cleanly when it disconnects. The server negotiates the protocol version
  (2024-11-05 to 2025-11-25) instead of echoing whatever the client asks for.
- **Faster scans.** A module now handles several events at once (up to 8 by
  default, set with `module_concurrency`), where before each module worked
  through its queue one event at a time. Modules that call a rate-limited
  service, or already fan out inside one handler (port sweeps, brute force),
  keep to 1 or 2. On the synthetic benchmark a 400-host scan finishes in 4.2s
  instead of 31.5s.
- The engine's dispatcher never waits on a module's queue, so one slow module
  no longer holds up the others, and a busy scan can no longer deadlock between
  a full module queue and a full event bus. A small scan ends as soon as its
  last handler finishes instead of on the next half-second tick.
- Requests to one host are capped across all modules (`per_host_limit`,
  default 4) for every request, including the ones that previously skipped the
  cap. A data source that answers 429 or 503 is asked again after its
  `Retry-After` (`http_retries`, default 2), and response bodies are read up
  to `max_body_bytes` (10 MB).
- Correlation rules are compiled once and run against an index of events by
  type, in parallel: 50,000 events take 0.23s instead of 3.7s, with the same
  findings.
- Storage: one writer connection and a pool of read-only connections, events
  written in multi-row batches (2.6x the insert rate), each scan keeps its
  event count (listing scans no longer counts every event row: 0.4ms instead
  of 81ms for 160,000 events), and new indexes for event pages and diffs. An
  existing database is upgraded in place the first time it is opened.
- The minimum supported Rust version is now **1.89** (was 1.80). The locked
  dependencies (uuid, tokio, clap, time, and rand 0.10 through quinn) already
  needed it, so building from source on 1.80 had stopped working; the CI job
  meant to catch this was running stable Rust. It now runs 1.89.
- CI runs clippy on tests and benches too (`--all-targets`).

### Fixed
- Modules kept what they had already looked up, and how much they had fetched,
  for the life of the process. In `spiderfootplus serve` (and so for every
  monitor) a second scan skipped whatever an earlier scan had seen, fetch caps
  stayed spent, and `origin_discovery` compared every later target with the
  first target's site. That state now belongs to each scan.
- A module handler that panicked left the scan running forever; it is now
  logged as a module error and the scan carries on.
- `scan --stream` with piped or JSON/CSV output could drop rows when it fell
  behind a fast scan; missed rows are now printed from the database at the end.

## [0.7.0] - 2026-12-04

### Added
- **Spiderfootplus Cloud**: keep scan results in your account on
  spiderfootplus.com and browse them there (grade, findings with evidence,
  events, and what changed between runs). `spiderfootplus cloud login`
  stores a token made on the account page; `cloud push`, `scan --push`,
  `watch --push` and the web UI's **Save to account** upload a scan;
  `cloud list` and `cloud whoami` show what is stored. Scans are stored
  encrypted and private to the account; nothing is uploaded unless you push
  it. See `docs/guides/cloud.md`.
- **Monitors**: `spiderfootplus serve` re-scans targets on a schedule (hourly
  to weekly), compares each run with the last, and alerts on change. Set them
  up on the web UI's new Monitoring page or with `/api/monitors`.
- Change alerts in the format of their destination: Slack incoming webhooks
  get a Slack message, Discord webhooks an embed coloured by the worst new
  finding, other URLs JSON as before (now with `summary` and a link to the
  scan when known).
- `watch --alert-on any|findings|low|medium|high|critical` sends an alert only
  for changes that matter, and `--webhook-secret` signs the body with
  HMAC-SHA256 (`X-Spiderfootplus-Signature: sha256=<hex>`). Monitors have the
  same two settings.
- The web UI's Settings page checks every module's data source (the same
  check as `spiderfootplus health`), and the module picker flags modules
  whose source failed (`GET`/`POST /api/health`).
- A benchmark of SpiderFoot and Spiderfootplus on the same target
  (`docs/benchmarks/spiderfoot.md`), with the comparison script in
  `scripts/benchmark/compare-spiderfoot.py`.
- Offline tests for 13 data-source modules (`crates/spiderfootplus-modules/tests/sources.rs`):
  each runs against a recorded answer from the real service, and a check
  fails any module that hides an outage.

### Fixed
- `dns_resolve` missed the IPv6 addresses of every host that also has an
  IPv4 address: the resolver asked for IPv6 only when there was no IPv4
  answer. It now asks for both, which also fixes reverse-lookup validation
  for IPv6 addresses. Found by the SpiderFoot comparison.
- Six modules treated a failing data source as "nothing found": `asn_map`,
  `geoip`, `internetdb`, `passive_dns`, `related_domains` and `infostealer`.
  A blocked, rate-limited or failing source is now recorded as a module
  error (and lowers the scan's confidence) instead of looking like a clean
  result; a 404, which these services use for "no record", is still treated
  as nothing found. `passive_dns` keeps one source's results when the other
  fails and notes the failure, and HackerTarget's "API count exceeded"
  answer (sent as HTTP 200) is recognised.

- Legacy modules ported to their services' current APIs (checked offline by
  `modules/tests/legacy_ports.py`, now part of CI):
  - `sfp_censys`: Censys Platform API v3. Legacy Search was decommissioned
    on 2026-09-30, so the module returned nothing. The key is now a Platform
    personal access token (`api_key`, replacing the API ID and secret).
    It also stopped dropping every host under the default 90-day age limit
    and reporting no ports (v3 sends `tcp`, not `TCP`).
  - `sfp_virustotal`: API v3 (v2 is retired). It reports how many engines
    flag a host or address, and lists subdomains, siblings and resolutions.
  - `sfp_etherscan`: Etherscan API V2; an error answer is reported instead
    of crashing on a non-numeric balance.
  - `sfp_dnsdumpster`: the DNSDumpster API with a free key (`api_key`); the
    website form it scraped needs a sign-in now.
  - `sfp_filemeta`: reads PDF metadata with `pypdf`. It imported `PyPDF2`,
    which is not installed, so it failed to load.
  - `sfp_dnszonexfer`: lists every host with an A, AAAA or CNAME record, not
    only a node's first record, and no longer reports the apex as `@.<domain>`.
  - `sfp_accounts`: puts the username into WhatsMyName POST bodies and sends
    each site's headers, so those sites are actually checked.

## [0.6.0] - 2026-12-03

### Added
- **New web UI** (`spiderfootplus serve`). Each scan has an overview with the
  posture grade, key counts, the severity mix, top findings and a live event
  feed; findings grouped by severity with the rule's explanation and the
  evidence events; an event table with type facets, search, module and risk
  filters, and a side panel tracing how each event was found; a relationship
  graph with type filters, search, grouping of repeated leaves, a
  findings-only view and focus on one event; a Changes tab comparing the scan
  with an earlier one of the same target; and the log. Exports download with
  the API token, so they work with auth on. Light and dark themes, works on a
  phone, and loads nothing from the internet (strict Content Security Policy).
- API keys can be set and removed from the web UI's Settings page. They go
  into the encrypted key store and apply to the next scan without a restart.
- API: `GET /api/rules`, `GET /api/keys`, `PUT`/`DELETE /api/keys/{module}`,
  `GET /api/scans/{id}/grade` and `GET /api/scans/{id}/diff`, all in
  `openapi.yaml` (which now also documents `/export`).
- `spiderfootplus health`: runs every module that depends on an outside data
  source against a known-good input and reports which sources are failing
  (exit code 4 when one is). A nightly workflow runs it, publishes
  `health.json` to the `status` branch and keeps a `module-health` issue up to
  date.

### Fixed
- `cve_lookup` missed every nginx CVE filed since 2020: NVD now lists nginx
  under the vendor `f5`. It now queries both vendors and merges the results
  (nginx 1.18.0 goes from 0 CVEs to 6, including the actively-exploited HTTP/2
  Rapid Reset).
- `cve_lookup` no longer reports an NVD error or rate limit as "no CVEs"; the
  module now records the error.
- `cert_intel` now leaves a note when the certificate-transparency source is
  down, instead of finishing silently with no results.

### Security
- `url` updated to 2.5.9 (RUSTSEC-2026-0592: stack overflow in `Url::origin()`
  on nested `blob:` URLs).

## [0.5.1] - 2026-12-03

### Changed
- **Renamed from Better Spider to Spiderfootplus.** The command is now
  `spiderfootplus`, environment variables are `SPIDERFOOTPLUS_*`, the default
  database is `spiderfootplus.db`, the starter config is `spiderfootplus.yaml`,
  the per-user config folder is `spiderfootplus`, the crates are
  `spiderfootplus-*`, release archives are `spiderfootplus-<target>`, the
  Docker image is `ghcr.io/osintambition/spiderfootplus`, and the repository is
  `osintambition/spiderfootplus` (old URLs redirect).
- The old names keep working for now: `bspider` (with a note), `BSPIDER_*`
  variables, an existing `better-spider.db` and `better-spider` config folder
  (stored API keys included), and `bspider-*` release archives in the install
  scripts, which also add a `bspider` alias.

### Added
- Website: presented as "Spiderfootplus" (name, wordmark, metadata, social
  card, llms.txt and the hosted MCP server); the CLI is still `bspider`.
- Website: SEO (keyword-focused title and description, JSON-LD for the
  software, site and FAQ, a generated social card and app icons, web manifest,
  sitemap dates, IndexNow), a "Coming from SpiderFoot?" section, an FAQ, and
  a Sign in / Admin link in the header.
- Website: admin at `/admin` (Sign in with OSINTverse) with visitor, AI-agent
  and MCP analytics from PostHog; cookieless PostHog analytics; AI-agent
  detection in a Cloudflare Worker; a hosted read-only MCP server at
  `https://spiderfootplus.com/mcp`; `/llms.txt` and `/index.md` for agents.
- Project website in `website/` (Next.js, Tailwind CSS, shadcn/ui, Bun) in the
  OSINTverse design system. Its numbers are read from the repository at build
  time.
- `AGENTS.md` with build, test, CI and convention notes for coding agents.
- Better Spider mark (`assets/brand/mark.svg`), used by the README.
- Community-health and policy files: `SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, this changelog, and issue/PR templates.
- `deny.toml` and a `cargo-deny` CI job (advisories + permissive license
  allow-list + banned/duplicate crates).

### Changed
- Repository links, badges, the Docker image and the install scripts' default
  download repo now point to `osintambition/better-spider`; the old
  `osintverse/better-spider` and `Sushant-69x/better-spider` URLs returned 404.
- README: correct correlation-rule count (47), Windows build prerequisites, the
  Rust 1.85 floor for the `legacy` feature, a documentation index, and the
  missing demo GIF and broken `docs/responsible-use.md` link removed.
- `bs-python` ported to pyo3 0.30.
- README overhauled: accurate feature counts, a capability table, real sample
  output, responsible-use disclaimer, and install methods.
- CI workflows hardened: GitHub Actions pinned to commit SHAs and least-privilege
  `permissions` blocks.

### Security
- `bs-api` CORS tightened (no longer fully permissive alongside bearer auth).

## [0.5.0]

### Added
- `origin_discovery`: find a CDN-fronted site's real origin server among
  discovered IPs (content match + no CDN edge headers).
- `scandb_pivot`: reverse-pivot on the target's favicon hash through
  internet-wide scan databases (Shodan/FOFA, opt-in with your own key).
- OPSEC controls: `--proxy`, `--tor`, `--user-agent`, and `--strict` to drop
  modules that open raw TCP connections which bypass a proxy; a per-scan exposure
  summary.
- `graphql_fingerprint`: identify the GraphQL engine behind an endpoint.
- CVE findings now flag when a public exploit reference exists.

### Changed
- `cve_lookup` verifies each CVE applies to the detected version (removes
  false positives from NVD's permissive CPE search).
- Severity event labels no longer imply "CVE" for non-CVE findings.

### Removed
- Two false-positive-prone secret detectors.

## [0.4.0] – [0.4.24]

Incremental releases adding modules and content: CVE enrichment (NVD/KEV/EPSS),
Shodan InternetDB, ASN mapping, passive DNS, mail security, cloud ranges/buckets,
WAF detection, favicon hashing, source-map scanning, infostealer/breach exposure,
TLS/DNS posture, certificate-transparency intelligence, service fingerprinting,
account discovery, Gravatar, 40+ technology fingerprints, 12 DevOps/data
control-plane exposure templates, and correlation-rule fixes.

## [0.1.0] – [0.3.0]

Initial engine, storage, CLI, REST API, correlation engine, template
vulnerability-check engine, and the first native Rust modules.

[Unreleased]: https://github.com/spiderfootplus/spiderfootplus/compare/v0.15.0...HEAD
[0.15.0]: https://github.com/spiderfootplus/spiderfootplus/releases/tag/v0.15.0
[0.14.0]: https://github.com/spiderfootplus/spiderfootplus/releases/tag/v0.14.0
[0.13.0]: https://github.com/spiderfootplus/spiderfootplus/releases/tag/v0.13.0
[0.12.0]: https://github.com/spiderfootplus/spiderfootplus/releases/tag/v0.12.0
[0.11.0]: https://github.com/spiderfootplus/spiderfootplus/releases/tag/v0.11.0
[0.10.0]: https://github.com/spiderfootplus/spiderfootplus/releases/tag/v0.10.0
