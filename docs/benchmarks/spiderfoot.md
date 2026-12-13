# Benchmark: SpiderFoot and Spiderfootplus

A side-by-side run of SpiderFoot and Spiderfootplus on the same target, with
the same use case, on the same machine. It is one measurement, not a verdict:
read the [limits](#limits) before quoting a number.

## Setup

| | |
| --- | --- |
| Date | 3 December 2026 |
| Target | `spiderfootplus.com` (owned by this project; a small site behind Cloudflare) |
| Use case | **Passive**: both tools only query third-party sources, nothing is sent to the target's own servers |
| Machine | Windows 11, 8 cores, 8 GB RAM, home broadband |
| API keys | none, for either tool |
| SpiderFoot | `master` at commit `0f815a2` (2023-11-05), Python 3.12. The 4.0 release does not install on Python 3.12: its pinned `pyyaml<6` fails to build. |
| Spiderfootplus | 0.6.0 plus the IPv6-lookup fix that shipped in 0.7.0, release build |

The tools ran one after the other, not at the same time.

```sh
# SpiderFoot (from its source folder, in a virtualenv with its requirements)
python sf.py -s spiderfootplus.com -u passive -o json > spiderfoot.json

# Spiderfootplus
spiderfootplus scan spiderfootplus.com -p passive -o json > spiderfootplus.json

# Compare
python -I scripts/benchmark/bench.py compare spiderfoot.json spiderfootplus.json spiderfootplus.com
```

[Run it yourself](#run-it-yourself) does all three for a list of targets.

## Results

| | SpiderFoot | Spiderfootplus |
| --- | --- | --- |
| Time to finish | 1,108 s (18.5 min) | 41 s |
| Hostnames under the domain | 1 | 2 (the apex and `www`) |
| IP addresses of the target | 4 (2 IPv4, 2 IPv6) | 4 (2 IPv4, 2 IPv6) |
| Events in the output | 620 | 36 |
| of which about other sites on the same shared addresses (co-hosted, affiliate) | 490 | 0 |
| Target's addresses reported as malicious | 10 events (PhishStats, Maltiverse) | 0 |
| Modules that produced events | 23 | 9 |
| Errors | 484 `ERROR` log lines, 105 of them Python tracebacks | 1 module error (the Wayback Machine was down) |
| Export | 33 of 653 lines in the JSON export are not valid JSON | valid JSON |

### What the numbers mean

- **Both found the same infrastructure.** Each tool found the same four
  addresses. Spiderfootplus also listed `www.spiderfootplus.com`, which it
  got from certificate-transparency logs.
- **Most of SpiderFoot's output is about other people's sites.** The target
  sits on Cloudflare's shared edge addresses. SpiderFoot looks up every other
  site on those addresses, and their WHOIS records and contact emails, which
  produces 490 events about unrelated domains. Spiderfootplus marks the
  addresses as a Cloudflare edge (`PROVIDER_HOSTING`) and does not pivot on
  them.
- **The "malicious" results are about the shared addresses, not the target.**
  PhishStats and Maltiverse list the Cloudflare addresses because some other
  site behind them was reported. For this target, that is noise. For a site on
  dedicated hosting, the same lookup is a real signal.
- **Where SpiderFoot's time went was not profiled.** It ran more modules
  and followed the co-hosted sites (490 events). Its log also shows modules
  waiting on unreachable services. How much of the 18 minutes each of these
  took is not measured here.

### What it found in Spiderfootplus

The first run, with 0.6.0 as released, found only the two IPv4 addresses.
`dns_resolve` used the resolver's default strategy, which asks for IPv6
only when a name has no IPv4 address. That is fixed in
0.7.0. The table
above is the run after the fix.

## Three targets, 14 December 2026

The same comparison, run by `bench.py` on three targets: the project's own
site and two sites whose owners publish permission to scan them
([pentest-ground.com](https://pentest-ground.com/), run by Pentest-Tools.com,
and [ginandjuice.shop](https://ginandjuice.shop/about), run by PortSwigger).
Passive use case, no API keys for either tool, the tools one after the other.
Spiderfootplus is 0.12.0 plus five commits (`6e1d0b8`), a release build;
SpiderFoot is `master` at `0f815a2` on Python 3.12, as above. The machine was
not idle: compile jobs ran on it during parts of the run, so read the times
as rough.

| Target | Tool | Time | Hostnames under the target | Addresses | Events | About other sites | Malicious | Errors |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| spiderfootplus.com | SpiderFoot | 811 s | 1 | 4 | 636 | 495 | 10 | 340 log lines, 101 tracebacks, 33 export lines not valid JSON |
| | Spiderfootplus | 29 s | 2 | 4 | 38 | 0 | 0 | 0 |
| pentest-ground.com | SpiderFoot | 710 s | 7 | 2 | 314 | 144 | 10 | 290 log lines, 36 tracebacks, 1 export line not valid JSON |
| | Spiderfootplus | 69 s | 11 | 7 | 296 | 37 | 0 | 12 in 3 modules |
| ginandjuice.shop | SpiderFoot | 625 s | 1 | 2 | 318 | 131 | 7 | 364 log lines, 19 tracebacks, 2 export lines not valid JSON |
| | Spiderfootplus | 91 s | 1 | 4 | 62 | 22 | 0 | 9 in 3 modules |

What only one tool found:

| Target | Hostnames only SpiderFoot | Hostnames only Spiderfootplus | Addresses only SpiderFoot | Addresses only Spiderfootplus |
| --- | ---: | ---: | ---: | ---: |
| spiderfootplus.com | 0 | 1 | 0 | 0 |
| pentest-ground.com | 1 | 5 | 0 | 5 |
| ginandjuice.shop | 0 | 0 | 0 | 2 |

- **SpiderFoot took 10 to 14 minutes a target, Spiderfootplus 29 to 91
  seconds.** Where SpiderFoot's time went was not profiled here either.
- **Neither tool found everything.** On pentest-ground.com SpiderFoot found
  `demo.pentest-ground.com`, which Spiderfootplus missed; Spiderfootplus
  found five hostnames and five addresses SpiderFoot did not.
- **Spiderfootplus was not error-free.** On the two outside targets
  `archive_urls`, `ip_owner` and `whois` reported errors (12 and 9 in all).
  The scans finished and said so in their summary.
- **Findings.** Spiderfootplus graded what it saw: 178 findings on
  pentest-ground.com, a deliberately vulnerable lab (exposed database ports,
  known-exploited CVEs from InternetDB), 1 on ginandjuice.shop and 2 on
  spiderfootplus.com. SpiderFoot's correlation results are not in its JSON
  export and are not counted.

## Limits

- **Few targets.** One small site in the first run, three in the second,
  two of them test labs. A large organisation or a different use case
  (footprint, investigate) would give different numbers. The comparison is
  worth repeating on more targets.
- **Different module sets.** Each tool's passive use case runs its own
  modules, so this compares the tools as shipped, not like for like per data
  source.
- **No API keys.** With keys, both tools query more sources.
- **Network and service variance.** Third-party services were slow or down
  during both runs (the Wayback Machine, among others). A rerun will differ
  by some seconds and a few events.
- **Not measured.** Memory, CPU, and the footprint use case. Footprint
  contacts the target's servers, which needs a target you own outright,
  not one behind a shared CDN.

## Run it yourself

`scripts/benchmark/bench.py` runs the comparison on a list of targets and
writes the tables. It needs Python 3.9 or later and nothing else.

```sh
# Spiderfootplus alone: time, hosts, addresses and module errors per target
python -I scripts/benchmark/bench.py run example.com example.org --out bench-out

# Next to SpiderFoot: point it at a SpiderFoot source folder, and at the
# Python that has SpiderFoot's requirements installed
python -I scripts/benchmark/bench.py run -f targets.txt --out bench-out     --spiderfoot ../spiderfoot --spiderfoot-python ../spiderfoot/venv/bin/python
```

For each target it runs Spiderfootplus, then SpiderFoot, one after the
other, and keeps each tool's output and log in `bench-out/<target>/`. At the
end it writes `bench-out/results.md` (the tables, as on this page) and
`bench-out/results.json` (the same numbers, with the hostnames and addresses
only one tool found).

| option | meaning |
| --- | --- |
| `-f FILE` | targets from a file, one per line, `#` for comments |
| `--bin PATH` | the Spiderfootplus binary, when it is not on `PATH` |
| `--profile NAME` | Spiderfootplus profile; `passive` unless you say otherwise |
| `--use-case NAME` | SpiderFoot use case; `passive` unless you say otherwise |
| `--timeout SECONDS` | stop a tool that runs longer; the row says it was stopped |
| `--resume` | skip targets the folder already has a run for |

`bench.py report bench-out` rebuilds the tables from the folder without
scanning again.

What to know before you quote a result:

- The scans go into a database of their own (`bench-out/benchmark.db`), so a
  run neither reads nor adds to the scans already on your machine.
- API keys you have stored are used. The setup table says how many, so a run
  with keys is not mistaken for one without.
- The passive profile sends nothing to the targets' own servers. Any other
  profile or use case does: use those only on targets you own.
- "Addresses" counts every address a tool reported, and "About other sites"
  counts its affiliate and co-hosted events. On a target behind a shared CDN
  both numbers are mostly about the CDN.

Rerun it on targets you are authorised to assess. Pull requests with more
results are welcome.
