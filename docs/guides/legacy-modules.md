# Legacy modules

Spiderfootplus can run the large set of legacy Python modules (`sfp_*`) in
addition to its native Rust modules. They cover many extra data sources —
threat-intelligence feeds, social-account discovery, breach and reputation
lookups, and more.

## How it works

A small bridge embeds a Python interpreter and loads each `sfp_*.py` as an
ordinary module: it watches and produces the same event types as a native
module, so a scan mixes native and legacy modules freely. The bridge is
behind a build feature, so the default binary carries no Python dependency
at all.

## Enabling them

The quickest way is the Docker image tagged `legacy`, which has Python, the
modules and their dependencies in it and loads them without any option:

```sh
docker run --rm -v "$PWD:/data" ghcr.io/spiderfootplus/spiderfootplus:legacy scan example.com -m sfp_abusech
```

The release binaries are built without the bridge, so outside Docker:

1. Build (or install) with the `legacy` feature:

   ```sh
   cargo install --path crates/spiderfootplus-cli --features legacy --force
   ```

2. Point a scan at the module directory, with `--legacy` or the
   `legacy_modules_dir` config key:

   ```sh
   spiderfootplus --legacy modules/legacy modules          # list them ([py] marker)
   spiderfootplus --legacy modules/legacy scan example.com -m sfp_abusech
   ```

   In `spiderfootplus.yaml`:

   ```yaml
   legacy_modules_dir: modules/legacy
   ```

`spiderfootplus modules` marks legacy modules `[py]`, and `[key]` when they need an
API key.

## API keys

Many legacy modules call a third-party API and need a key. Set it by the
module's name (without the `sfp_` prefix) under `api_keys`:

```yaml
api_keys:
  abuseipdb: "..."
  shodan: "..."
```

A key can also come from the environment, e.g. `SPIDERFOOTPLUS_API_KEY_SHODAN`.
Modules with no key configured skip themselves at the start of a scan.

## Notes

- All bundled modules load with `pip install -r modules/requirements.txt`
  (`sfp_filemeta` reads PDF metadata with `pypdf`, which it lists).
- Several modules were ported to the current version of their service's API,
  so their keys changed:
  - `sfp_censys` uses the Censys Platform API (Legacy Search was
    decommissioned on 30 September 2026). Its key is a Platform personal
    access token, set as `censys`; free accounts can look up hosts.
  - `sfp_dnsdumpster` uses the DNSDumpster API, which needs a free key
    (`dnsdumpster`); the website form it used to read needs a sign-in now.
  - `sfp_virustotal` uses API v3 and reports how many engines flag a host;
    `sfp_etherscan` uses Etherscan API V2. Their keys are unchanged.
  The ports are checked offline by `modules/tests/legacy_ports.py`.
- Legacy modules reach the network directly, so they obey the configured
  `proxy` but run under Python's own HTTP stack rather than the native
  client.
- Native modules are preferred where one exists (they are faster and need no
  Python); the legacy set fills in the many sources that have no native
  module yet.
- A legacy module whose native port is loaded (`sfp_shodan` beside `shodan`;
  also `abuseipdb`, `alienvault`, `certspotter`, `fullhunt`, `gravatar`,
  `hunter`, `leakix`, `projectdiscovery`, `securitytrails`, `urlscan`,
  `virustotal`, `whois`) is left out of the module sets the scanner picks by
  itself: both read the same source with the same key, and running both
  would spend the key's quota twice. It is still listed, and still runs when
  you name it: `-m sfp_shodan`. Some legacy modules read more of their
  source than the native port does (`sfp_leakix` reports leaks and services,
  `sfp_alienvault` reports URLs), so name them when you want that.
