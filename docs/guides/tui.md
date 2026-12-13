# The terminal interface

`spiderfootplus tui` opens a full-screen view of your scans in the terminal: the
scan list, a scan as it runs, its findings with the events behind each one, a
filterable event table, the health of every module and what changed since the
previous scan of the same target. It reads the same database as `scans`,
`show` and the web UI, so a scan started anywhere shows up in all of them.

```sh
spiderfootplus tui                  # the scan list
spiderfootplus tui last             # open the newest scan
spiderfootplus tui example.com      # open the newest scan of a target
```

It needs a terminal of 64 columns by 14 rows or more. Run from a script or a
pipe it stops with an error: there, `scans`, `show` and `events` print the same
data.

## The scan list

Each row is a scan: its short id, status, posture grade, number of findings,
number of events, target and when it was created. A running scan has no grade
yet. `enter` opens a scan, `n` starts one, `d` deletes the selected scan (after
asking) and `r` reads the list again.

## Starting a scan

`n` opens a dialog: type the target, pick a profile with `tab` (or `←` `→`),
press `enter`. The dialog says how many modules the profile runs and warns
when a proxy is set and some of those modules connect directly. A target that
cannot be read, or one your scope rules exclude, is refused there and nothing
starts.

The scan runs inside the interface. `p` pauses and resumes it and `s` stops it
(after asking); a stopped scan keeps what it found. Quitting while a scan is
running asks first, then stops it; `spiderfootplus resume <scan>` continues it
later.

A scan that another process is running (the CLI, `serve`, an agent over MCP)
can be followed here but not paused or stopped from here.

Scan only what you own or are authorised, in writing, to test.

## Inside a scan

The top line shows the status, the grade, the event and module counts, how
long the scan took and its short id. Below it are five tabs, chosen with `1`
to `5` or `tab`:

| Tab | What it shows |
| --- | --- |
| **Overview** | counts of what was found by type, the top findings, and the latest events while the scan runs |
| **Findings** | every finding by severity; below it, what the rule means and the events that are its evidence |
| **Events** | the types on the left, the events of the selected type on the right |
| **Modules** | each module's events, errors and time, with its log lines |
| **Changes** | what is new and what is gone compared with the previous scan of the same target |

`→` moves into the right-hand or lower pane and `←` moves back. `enter` on an
event opens its details: the full data, the module that produced it and the
chain of events that led to it, from the target down.

`/` asks for a text and shows only the events that contain it, across every
type; an empty search clears it.

## False positives

`f` marks the selected event as a false positive, or clears the mark. The
event stays in the scan; the findings are worked out again without it and
without what was found from it, and the grade follows. It is the same mark the
web UI and the REST API set.

## Keys

| Key | What it does |
| --- | --- |
| `↑` `↓` or `j` `k` | move |
| `PgUp` `PgDn`, `g` `G` | a page; the top and the end |
| `enter` | open a scan, or an event's details |
| `→` `←` or `l` `h` | into the right-hand pane, and back |
| `1`–`5`, `tab` | Overview, Findings, Events, Modules, Changes |
| `/` | show only events containing a text |
| `f` | mark the selected event as a false positive, or clear it |
| `n` | new scan |
| `p`, `s` | pause or stop a scan started here |
| `d` | delete the selected scan |
| `r` | read again |
| `q`, `esc` | back; quit from the scan list |
| `ctrl+c` | quit |
| `?` | this list |

## Against a server

```sh
spiderfootplus --server http://10.0.0.5:5001 --token … tui
```

reads that server's scans instead of this machine's. It is read-only there:
starting and deleting scans and marking false positives are refused with a
message. Use the server's web UI for those.

## Colour and logs

Set `NO_COLOR` for no colours; selection is then shown in reverse video and
severity in words. Log lines (`-v`) are held while the interface is open and
printed when it closes, so they never draw over it.

## What it leaves to other interfaces

The relationship graph is in the web UI (`spiderfootplus serve`). Reports and
exports are commands: `report <scan>` and `export <scan>`.
