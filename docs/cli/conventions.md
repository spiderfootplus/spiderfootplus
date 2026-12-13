# Flag conventions

The CLI aims to be predictable: once you know the conventions you can guess the
flag. Short flags mean the same thing in every command that has them.

## Global flags (work on any command)

| Short | Long | Meaning |
| --- | --- | --- |
| `-c` | `--config` | Config file (YAML) |
| `-v` | `--verbose` | More log detail (`-v`, `-vv`, `-vvv`) |
| `-q` | `--quiet` | Errors and results only: no banner, live panel, summary or hints |
| | `--server` | Use a running `spiderfootplus serve` instead of this machine (see below) |
| | `--token` | API token for `--server` |
| | `--proxy`, `--tor` | Route web traffic through a proxy or local Tor |
| | `--user-agent` | User-Agent for web requests |
| | `--legacy` | Directory of legacy Python modules (only in a build with the `legacy` feature) |

`spiderfootplus --help` lists these under **Global options**; each command's
`--help` ends with examples.

## Shared conventions

| Short | Long | Meaning |
| --- | --- | --- |
| `-o` | `--output` | Output **format** (`tab`, `json`, `csv`, `md`, …; each command lists its own) |
| | `--json` | JSON output, on every command that prints data (same as `-o json` where `-o` exists) |
| `-m` | `--modules` | Modules to run |
| `-u` | `--use-case` | Use case (`passive`, `footprint`, `investigate`, `all`) |
| `-t` | `--type(s)` | Filter by event type |
| `-x` | `--exclude` | Hide event types from the live stream |
| `-f` | `--targets-file` | A file of targets (`scan`) |
| `-b` | `--bind` | Address to listen on (`serve`) |
| `-y` | `--yes` | Skip a confirmation prompt |
| | `--out` | Write to a **file** (path) |

Three rules worth remembering:

* **`-o` is always a format, `--out` is always a file.** `scan … -o json` prints
  JSON; `scan … --out run.json` writes an export file.
* **`--json` works wherever there is data**: `scans`, `show`, `events`,
  `report`, `scan`, `modules`, `providers`, `types`, `rules`, `templates`,
  `profiles`, `keys list`, `cloud list`, `cloud whoami`, `health`.
* **Reading is lowercase, destructive needs `-y`.** `delete` asks before removing
  a scan unless you pass `-y`.

### Going away

`report -b` (for `--brief`) and `providers -f` (for `--free`) meant something
else in other commands. They still work in this release, with a note, and will
be removed; use `--brief` and `--free`.

## Output: data on stdout, everything else on stderr

Data (event rows, JSON, reports, exports) goes to stdout. Banners, the live
panel, summaries, hints, notes and logs go to stderr. So
`spiderfootplus scan … --json > out.jsonl` is always clean, and
`spiderfootplus events last | head` stops quietly when `head` has enough.

Colour and the aligned layout appear only on a real terminal. When output is
redirected, piped, or `-o json|csv` is set (or `NO_COLOR` is in the
environment), the same command prints plain, parseable text.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Done |
| `1` | Something failed (the message says what), including a `scan --push` upload that failed |
| `2` | The command line is wrong (an unknown flag, a missing argument, an `-o` format the command does not have), or `try` could not set the module up (a missing key, for example) |
| `3` | `watch --once` found changes since the last scan |
| `4` | `health` found a data source that is failing |

## Against a server

With `--server http://host:5001` (and `--token`, or `SPIDERFOOTPLUS_SERVER` and
`SPIDERFOOTPLUS_TOKEN`), these commands use that server's scans and keys instead
of this machine's: `scan`, `scans`, `show`, `report`, `dossier`, `summarize`,
`events`, `export`, `diff`, `delete`, `resume`, `modules` and `keys`. They read the scan
from the server, so their output is the same as on the server's machine.
`tui` reads the server's scans too, read-only.

`watch` and `correlate` run where the database is; with `--server` they stop
with an error. `try`, `health` and `cloud` always use this machine, and say so
if you type `--server`.
