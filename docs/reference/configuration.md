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
   `SPIDERFOOTPLUS_CONFIG_DIR` names another folder; the Docker image sets it
   to `/data/config`, so the key store is kept in the data volume.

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

### PostgreSQL

The database can be a PostgreSQL server instead of a file. Give its URL
where a path would go:

```sh
export SPIDERFOOTPLUS_DATABASE='postgres://user:password@host:5432/name'
```

The tables are made on first use. Every command works the same on both;
scans made in a SQLite file are not copied over. Use it when several
machines must see the same scans, or when the scans must outlive the machine
that ran them. A scan is slower than on a local file, because every batch of
events crosses the network.

The URL holds the password, so prefer the environment variable to the config
file, and keep a config file that has it out of version control.
`spiderfootplus config`, the `serve` banner and error messages show the URL
with the password replaced by `***`. A connection is encrypted when the
server offers TLS; add `?sslmode=require` to refuse a server that does not.

## Settings

```yaml
database: /path/to/spiderfootplus.db   # optional; :memory: for throwaway runs; or a postgres:// URL
max_concurrency: 64             # module handlers running at once, across all modules
module_concurrency: 8           # handlers one module may run at once (1 = one at a time)
handler_timeout_secs: 1800      # longest one module may work on one event; 0 = no limit
max_scan_secs: 0                # longest a scan may run; 0 = no limit (scan --max-time sets it)
queue_memory_mb: 256            # event data waiting for modules kept in memory; the rest waits on disk
retention_days: 0               # serve: delete scans older than this many days; 0 = keep everything
http_timeout_secs: 20
per_host_limit: 4               # HTTP requests in flight to one host, across all modules
http_retries: 2                 # retries after a 429 or 503 (honours Retry-After)
max_body_bytes: 10485760        # largest response body read; the rest is dropped
user_agent: Spiderfootplus/<version>  # User-Agent for web requests (--user-agent)
queue_depth: 10000              # events the bus holds before modules that emit wait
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

`retention_days` applies to `spiderfootplus serve`: every six hours it deletes
scans older than that, always keeping the newest scan of each target and any
scan that has not ended. From the command line, `spiderfootplus prune
--older-than 90d` does the same once and also shrinks the database file.

## Environment variables

Every value can come from the environment — useful for CI and containers:

| Variable | Sets |
| --- | --- |
| `SPIDERFOOTPLUS_DATABASE` | database path, or a `postgres://` URL |
| `SPIDERFOOTPLUS_PROXY` | proxy URL |
| `SPIDERFOOTPLUS_MAX_CONCURRENCY` | concurrency |
| `SPIDERFOOTPLUS_MODULE_CONCURRENCY` | handlers per module |
| `SPIDERFOOTPLUS_HANDLER_TIMEOUT` | longest one module may work on one event, in seconds |
| `SPIDERFOOTPLUS_MAX_TIME` | longest a scan may run, in seconds |
| `SPIDERFOOTPLUS_RETENTION_DAYS` | days `serve` keeps a scan; 0 keeps everything |
| `SPIDERFOOTPLUS_LEGACY_MODULES` | legacy module directory |
| `SPIDERFOOTPLUS_API_KEY_<MODULE>` | an API key, e.g. `SPIDERFOOTPLUS_API_KEY_SHODAN` |
| `SPIDERFOOTPLUS_CONFIG` | config file path |
| `SPIDERFOOTPLUS_CONFIG_DIR` | the folder of the key store, saved profiles and per-user config file |
| `SPIDERFOOTPLUS_DATA_DIR` | the folder of the default scan database |
| `SPIDERFOOTPLUS_KEYS_PASSPHRASE` | a passphrase to encrypt the key store under |
| `SPIDERFOOTPLUS_BIND` | `serve`: the address to listen on (`--bind`) |
| `PORT` | `serve`: the port, when the address names none |
| `SPIDERFOOTPLUS_PUBLIC_URL` | `serve`: the address people open the web UI at (`--public-url`) |
| `SPIDERFOOTPLUS_API_TOKEN` | `serve`: the sign-in token (`--token`) |
| `NO_COLOR` | disable coloured output |

A variable set to nothing (`SPIDERFOOTPLUS_PROXY=`, a blank field on a hosting
platform) is treated as not set. Running `serve` on a server is covered in
[Deploying to a server or the cloud](../guides/deploying.md).

Which providers need a key, and which still have a free tier, is in
[Data providers](providers.md).
