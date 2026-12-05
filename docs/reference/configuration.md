# Configuration

Spiderfootplus reads a YAML config file and overlays `SPIDERFOOTPLUS_*` environment
variables on top. Nothing is required — it runs on sensible defaults.

## Create a config

```sh
spiderfootplus init                 # writes a starter config, checks the setup, shows next steps
spiderfootplus config --init        # just writes the starter config
spiderfootplus config               # which file is in use, and the resolved settings
```

The config file is found without `-c`, in this order:

1. `-c <file>` or `SPIDERFOOTPLUS_CONFIG` (an error if that file does not exist);
2. `spiderfootplus.yaml` in the current folder;
3. `spiderfootplus.yaml` in your configuration folder, which is where `init`
   writes it (`~/.config/spiderfootplus` on Linux, `~/Library/Application
   Support/spiderfootplus` on macOS, `%APPDATA%\spiderfootplus\config` on
   Windows; the same folder holds the key store and saved profiles).

## Where scans are stored

Scans go to one database, so every folder sees the same scan list:

1. `database:` in the config file, or `SPIDERFOOTPLUS_DATABASE`;
2. a `spiderfootplus.db` already in the current folder, so existing setups
   keep their data;
3. otherwise `spiderfootplus.db` in your data folder: `SPIDERFOOTPLUS_DATA_DIR`
   if set, else `~/.local/share/spiderfootplus` on Linux,
   `~/Library/Application Support/spiderfootplus` on macOS and
   `%LOCALAPPDATA%\spiderfootplus\data` on Windows. The Docker image sets
   `SPIDERFOOTPLUS_DATA_DIR=/data`.

`spiderfootplus config` prints the path in use.

## Settings

```yaml
database: /path/to/spiderfootplus.db   # optional; :memory: for throwaway runs
max_concurrency: 64             # module handlers running at once, across all modules
module_concurrency: 8           # handlers one module may run at once (1 = one at a time)
http_timeout_secs: 20
per_host_limit: 4               # HTTP requests in flight to one host, across all modules
http_retries: 2                 # retries after a 429 or 503 (honours Retry-After)
max_body_bytes: 10485760        # largest response body read; the rest is dropped
proxy: socks5://127.0.0.1:9050  # optional; Tor is just a socks5 proxy
legacy_modules_dir: modules/legacy

# API keys by module name (without the sfp_ prefix for legacy modules)
api_keys:
  shodan: "..."
  hunter: "..."

# Per-module option overrides
modules:
  port_scan:
    ports: "21,22,25,80,443,8080,8443"

# Scan scope for every scan (added to --skip / --only); see guides/scope.md
scope:
  skip: [status.example.com, 203.0.113.0/24]
  only: []
```

## Environment variables

Every value can come from the environment — useful for CI and containers:

| Variable | Sets |
| --- | --- |
| `SPIDERFOOTPLUS_DATABASE` | database path |
| `SPIDERFOOTPLUS_PROXY` | proxy URL |
| `SPIDERFOOTPLUS_MAX_CONCURRENCY` | concurrency |
| `SPIDERFOOTPLUS_MODULE_CONCURRENCY` | handlers per module |
| `SPIDERFOOTPLUS_LEGACY_MODULES` | legacy module directory |
| `SPIDERFOOTPLUS_API_KEY_<MODULE>` | an API key, e.g. `SPIDERFOOTPLUS_API_KEY_SHODAN` |
| `SPIDERFOOTPLUS_CONFIG` | config file path |
| `NO_COLOR` | disable coloured output |

Which providers need a key, and which still have a free tier, is in
[Data providers](providers.md).
