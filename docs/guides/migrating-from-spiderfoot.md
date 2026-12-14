# Migrating from SpiderFoot

For people who run SpiderFoot 4.0 (its last release, April 2022) and want the
same kind of scan from Spiderfootplus. It says what carries over, what does
not, and what to type instead.

Spiderfootplus is an independent project. It is not affiliated with
SpiderFoot or with Intel 471.

## In short

| | SpiderFoot 4.0 | Spiderfootplus |
| --- | --- | --- |
| Runs on | Python and its pinned packages; 4.0 does not install on Python 3.12 | one binary, no runtime |
| Event types | `INTERNET_NAME`, `IP_ADDRESS`, ... | the same names |
| Use cases | `passive`, `footprint`, `investigate`, `all` | the same four, plus profiles |
| Modules | `sfp_*` Python modules | native modules; the `sfp_*` modules run unchanged in the legacy runtime |
| API keys | per module, in the web UI | per module, same names without `sfp_`; `import spiderfoot --keys` copies them |
| Web UI | `sf.py -l 127.0.0.1:5001`, open by default | `spiderfootplus serve`, same address, a token by default |
| Stored scans | `spiderfoot.db` | its own database; `import spiderfoot` copies the scans in |

## Commands

| SpiderFoot | Spiderfootplus |
| --- | --- |
| `python3 sf.py -l 127.0.0.1:5001` | `spiderfootplus serve` |
| `sf.py -s example.com -u passive` | `spiderfootplus scan example.com -u passive` |
| `sf.py -s example.com -m sfp_dnsresolve,sfp_crt` | `spiderfootplus scan example.com -m dns_resolve,crtsh` |
| `sf.py -s example.com -o json` | `spiderfootplus scan example.com -o json` |
| `sf.py -s example.com -F IP_ADDRESS,INTERNET_NAME` | `spiderfootplus scan example.com -t IP_ADDRESS,INTERNET_NAME` |
| `sf.py -M` | `spiderfootplus modules` |
| `sf.py -T` | `spiderfootplus types` |
| `sf.py -C <scan-id>` | `spiderfootplus correlate <scan-id>` |
| `sf.py -d` | `-v`, `-vv` or `-vvv` |
| `sf.py -q` | `-q` |
| `sf.py -V` | `spiderfootplus --version` |
| `sfcli.py -s http://127.0.0.1:5001` | `spiderfootplus --server http://127.0.0.1:5001 --token ... scans` |

Every command is in the [CLI reference](../cli/reference.md).

### Flags that changed meaning

Five short flags exist in both tools and do different things. A script
copied over will run, and do something else.

| Flag | SpiderFoot | Spiderfootplus |
| --- | --- | --- |
| `-t` | collect these event types, and pick the modules for them | print only these event types; the modules do not change |
| `-x` | strict mode: only modules that take the target directly | hide these event types from the live read-out |
| `-f` | drop event types that were not asked for with `-t` | read targets from a file |
| `-S` | longest data to print | stream every event as it arrives |
| `-n` | strip newlines from data | name the scan |

There is no equivalent of SpiderFoot's `-t` module selection: choose the
modules with `-m`, a use case (`-u`) or a profile (`-p`). `--strict` is a
different switch too. It drops the modules that open their own connections
to the target, so a scan behind `--proxy` or `--tor` does not show your
address.

`-H`, `-r` and `-D` have no equivalent. Use `-o json` or `-o csv` and shape
the output with the tool you already pipe into.

## Targets

SpiderFoot reads a quoted target as a name or a username. Here, say which:

```sh
spiderfootplus scan jsmith --as username        # or: username:jsmith
spiderfootplus scan "Jane Doe" --as name        # or: name:Jane Doe
```

Domains, addresses, netblocks, ASNs, email addresses, phone numbers and
bitcoin addresses are recognised as before. Several targets go on one
command line, or in a file with `-f`.

## Use cases and profiles

`-u passive`, `-u footprint`, `-u investigate` and `-u all` choose modules
the way they do in SpiderFoot.

With no `-u`, `-m` or `-t`, SpiderFoot runs every module. Spiderfootplus runs
the `standard` profile: the external surface, with subdomains, common ports
and exposure checks. For everything, ask for it:

```sh
spiderfootplus scan example.com -u all
```

Profiles are new. A profile is a named set of modules and options (`quick`,
`standard`, `web`, `passive`, `full`, or one you save). See
[Scan profiles and watch](profiles-and-watch.md).

## Modules

Native modules have no prefix: `dns_resolve`, not `sfp_dnsresolve`.
`spiderfootplus modules` lists what is loaded.

A native module is not always a line-for-line port. It answers the same
question, sometimes from another source. The ones people use most:

| SpiderFoot | Spiderfootplus |
| --- | --- |
| `sfp_dnsresolve` | `dns_resolve` |
| `sfp_dnsbrute` | `dns_brute` |
| `sfp_dnsraw` | `dns_records` |
| `sfp_dnszonexfer` | `dns_posture` |
| `sfp_dnscommonsrv` | `dns_srv` |
| `sfp_dnsneighbor` | `ptr_sweep` |
| `sfp_crt` | `crtsh` |
| `sfp_certspotter` | `certspotter` |
| `sfp_sslcert` | `tls_cert`, `tls_health` |
| `sfp_whois` | `whois` |
| `sfp_ripe`, `sfp_arin` | `ip_owner`, `asn_map` |
| `sfp_archiveorg`, `sfp_commoncrawl` | `archive_urls` |
| `sfp_portscan_tcp` | `port_scan` |
| `sfp_spider`, `sfp_pageinfo` | `site_map` |
| `sfp_webserver`, `sfp_webframework`, `sfp_tool_whatweb`, `sfp_tool_wappalyzer` | `http_probe`, `tech_detect` |
| `sfp_whatcms`, `sfp_tool_cmseek` | `cms_detect` |
| `sfp_tool_wafw00f` | `waf_detect` |
| `sfp_tool_nuclei` | `template_scan` |
| `sfp_tool_trufflehog` | `secret_scan` |
| `sfp_tool_snallygaster` | `exposed_files` |
| `sfp_tool_dnstwist`, `sfp_similar` | `typosquat` |
| `sfp_junkfiles` | `junk_files` |
| `sfp_filemeta` | `file_meta` |
| `sfp_s3bucket`, `sfp_googleobjectstorage`, `sfp_digitaloceanspace` | `cloud_buckets` |
| `sfp_hosting` | `cloud_ranges` |
| `sfp_hackertarget`, `sfp_bingsharedip` | `cohost`, `related_domains` |
| `sfp_email` | `email_harvest` |
| `sfp_pgp` | `email_check` |
| `sfp_haveibeenpwned` | `breach` |
| `sfp_accounts` | `account_hunt` |
| `sfp_github` | `code_host_recon` |
| `sfp_phone`, `sfp_company`, `sfp_bitcoin`, `sfp_ethereum`, `sfp_iban`, `sfp_creditcard`, `sfp_errors` | `content_extract` |
| `sfp_webanalytics`, `sfp_google_tag_manager` | `web_analytics` |
| `sfp_ipapico`, `sfp_ipstack` | `geoip` |
| `sfp_blockchain`, `sfp_etherscan` | `crypto_address` |
| `sfp_numverify` | `phone_info` |
| `sfp_gleif` | `gleif` |
| `sfp_wikipediaedits` | `wikipedia_edits` |
| `sfp_apple_itunes` | `app_store` |
| `sfp_ahmia` | `darkweb_search` |
| `sfp_torexits`, `sfp_multiproxy` | `ip_anonymity` |
| `sfp_blocklistde`, `sfp_cinsscore`, `sfp_emergingthreats`, `sfp_greensnow`, `sfp_spamcop`, `sfp_dronebl`, `sfp_uceprotect` | `ip_blocklists` |
| `sfp_abusech`, `sfp_openphish`, `sfp_spamhaus` | `reputation` |
| `sfp_greynoise_community` | `ip_noise` |
| `sfp_mnemonic` | `passive_dns` |
| `sfp_shodan`, `sfp_virustotal`, `sfp_securitytrails`, `sfp_alienvault`, `sfp_abuseipdb`, `sfp_censys`, `sfp_greynoise`, `sfp_ipinfo`, `sfp_hunter`, `sfp_projectdiscovery`, `sfp_leakix`, `sfp_fullhunt`, `sfp_urlscan`, `sfp_gravatar` | the same name without `sfp_` |

Some native modules have no SpiderFoot counterpart: `cve_lookup`,
`takeover_check`, `origin_discovery`, `favicon_hash`, `cors_check`,
`graphql_fingerprint`, `js_endpoints`, `infostealer` and others.

### A module that has no native port

Run the original. The legacy runtime loads SpiderFoot's `sfp_*.py` files
as they are, beside the native modules, in the same scan:

```sh
docker run --rm -v "$PWD:/data" ghcr.io/spiderfootplus/spiderfootplus:legacy scan example.com -m sfp_robtex
```

The release binaries are built without Python. Outside Docker, build with
the `legacy` feature; [Legacy modules](legacy-modules.md) has the steps.
A module you wrote yourself for SpiderFoot goes in that module folder and
loads the same way.

When a legacy module and its native port are both loaded, a scan picks the
native one, so a key's quota is spent once. Name the legacy module with
`-m` when you want it.

## API keys

A key is named after its module, without `sfp_`, and the native module and
the legacy module of the same source read the same key. The keys saved in
SpiderFoot's settings can be copied over in one step:

```sh
spiderfootplus import spiderfoot --keys --no-scans   # from ~/.spiderfoot/spiderfoot.db
spiderfootplus import spiderfoot /path/to/spiderfoot.db --keys --no-scans
```

They go into the encrypted key store. A module that already has a key here
keeps it, and a credential in more than one part (a client ID with a secret)
is named and left for you to set. Or enter keys by hand:

```sh
spiderfootplus modules --needs-key     # which modules take a key
spiderfootplus keys set shodan         # prompts; stored encrypted
spiderfootplus health -m shodan        # does the key work?
```

`SPIDERFOOTPLUS_API_KEY_SHODAN=...` and the `api_keys` section of the config
file do the same ([Configuration](../reference/configuration.md)).

Two services changed since SpiderFoot 4.0, so their old keys no longer
work anywhere: `censys` takes a Censys Platform personal access token, and
`dnsdumpster` takes a DNSDumpster API key.

## Scans you already have

`import spiderfoot` copies them out of `spiderfoot.db`. The file is only
read:

```sh
spiderfootplus import spiderfoot --list            # the scans in the file
spiderfootplus import spiderfoot                   # copy them all
spiderfootplus import spiderfoot --scan A1B2C3D4   # or one, by SpiderFoot's ID or name
spiderfootplus scans                               # they are listed with the rest
```

Each scan keeps its events, the links between them, their times and the
false-positive marks, so `show`, `report`, `export` and the web UI work on
it. Two things differ. SpiderFoot keeps a row for each module that found a
thing and Spiderfootplus keeps the thing once, so a scan has fewer events
than it had rows. And findings are worked out again by Spiderfootplus's
correlation rules; SpiderFoot's own correlation results are not copied. The
details are in the [CLI reference](../cli/reference.md#import).

Keep the database file all the same: it is the original.

`diff` and `watch` compare a scan with an earlier scan of the same target,
and an imported scan counts. A new scan finds different things from a
SpiderFoot scan of the same target (see below), so read the first `diff`
against an imported scan as the change of tool, not a change in the target.

## Scripts and integrations

- **Output by event type.** The type names are SpiderFoot's, so a script
  that picks `IP_ADDRESS` or `INTERNET_NAME` rows out of the output keeps
  working. Check the column order of `-o csv` once.
- **The web API.** SpiderFoot's web endpoints (`/startscan`,
  `/scaneventresults`, ...) do not exist here. The REST API lives under
  `/api`, takes a bearer token, and has an OpenAPI description and Python
  and TypeScript clients ([SDKs](sdks.md)).
- **Correlation rules.** Rules are YAML with the sections SpiderFoot 4.0
  uses (`collections`, `aggregation`, `analysis`, `headline`). See
  [Write a correlation rule](writing-a-correlation-rule.md).

## What a scan does differently

- **It does not follow shared hosting.** SpiderFoot looks up every other
  site on a CDN's shared addresses, and their owners. Spiderfootplus marks
  the addresses as a CDN edge and stops there. Expect far fewer events on a
  target behind Cloudflare, and the same infrastructure. The
  [benchmark](../benchmarks/spiderfoot.md) has one measured run and its
  limits.
- **A failed module is reported.** A source that is down, a refused key or
  a used-up quota is recorded against the module and shown with the scan,
  not read as "nothing found".
- **A scan can be stopped and continued.** `--max-time` ends a scan and keeps
  what it found; `spiderfootplus resume <scan-id>` carries on.
- **The web UI asks for a token.** `serve` prints a sign-in link. `--no-auth`
  turns the token off, and only when the server listens on this machine.

## Next

- [Quick start](../getting-started/quickstart.md)
- [Scan profiles and watch](profiles-and-watch.md): re-scan on a schedule and
  be told what changed
- [Scope: --skip and --only](scope.md)
- [Legacy modules](legacy-modules.md)
