# Spiderfootplus compared with SpiderFoot

What each tool is today, side by side, for someone choosing between them.
Checked against SpiderFoot's public repository on 13 December 2026.

Spiderfootplus is an independent project. It is not affiliated with
SpiderFoot or with Intel 471.

## Side by side

| | SpiderFoot 4.0 | Spiderfootplus |
| --- | --- | --- |
| Last release | April 2022; last commit November 2023 | see the [changelog](https://github.com/spiderfootplus/spiderfootplus/blob/main/CHANGELOG.md) |
| Track record | more than a decade of use; packaged in Kali | new: 0.x, public since December 2026 |
| Licence | MIT | Apache-2.0 |
| Written in | Python | Rust |
| Install | Python and pinned packages; 4.0 does not install on Python 3.12 | one binary; Homebrew, Scoop, Cargo, Docker |
| Interfaces | web UI, command line | command line, terminal interface, web UI, REST API, MCP server |
| Modules | 231 Python modules | [native modules](https://spiderfootplus.com/modules), plus SpiderFoot's own modules through the [legacy runtime](../guides/legacy-modules.md) |
| Event types | its taxonomy | the same names |
| Findings | 37 correlation rules | [correlation rules](https://spiderfootplus.com/rules) in the same layout, a grade and a report for each scan |
| Vulnerability checks | by calling external tools (nuclei and others) | built-in [templates](https://spiderfootplus.com/templates) in a nuclei-compatible format; CVE lookup graded by KEV and EPSS |
| Stopping a scan | stop | stop, pause, resume, time limit |
| Change over time | none | `diff`, `watch`, monitors with alerts |
| Storage | SQLite | SQLite or PostgreSQL |
| API | the web UI's own endpoints | REST API with an OpenAPI description, Python and TypeScript clients |
| In a pipeline | output formats | exit codes, SARIF, a GitHub Action |
| Proxy | SOCKS and Tor settings | `--proxy`, `--tor`, and `--strict` to drop what would bypass them |

## Speed, measured on a few targets

On one small target behind Cloudflare, with the passive use case and no API
keys, SpiderFoot took 18.5 minutes and Spiderfootplus 41 seconds. Both
found the same four addresses. Most of the difference in output is
SpiderFoot following the other sites on Cloudflare's shared addresses. A
second run on three targets gave 10 to 14 minutes a target for SpiderFoot
and 29 to 91 seconds for Spiderfootplus.

That is a handful of runs on small targets. [The benchmark](spiderfoot.md)
has the set-up, the limits and a script to repeat it on targets of your own.

## When SpiderFoot is still the better choice

- **Your work lives in it.** `import spiderfoot` copies the scans and saved
  API keys out of `spiderfoot.db`, but SpiderFoot's own correlation results
  stay behind, and its web UI is the one your team knows.
- **You want shared hosting followed.** SpiderFoot looks up every site on a
  shared address. Spiderfootplus stops at a CDN's edge on purpose.
- **You need a long track record.** Spiderfootplus is new. Its engine has
  tests and a nightly check of its data sources, not ten years of use.
- **Your scripts call its web endpoints.** They need rewriting for the
  REST API here.

## When to move

- SpiderFoot will not install on the Python you have.
- Scans run for hours, or do not finish.
- You want to know what changed since the last scan, on a schedule.
- You want findings in CI, a ticket or an agent, not only a web page.

[Migrating from SpiderFoot](../guides/migrating-from-spiderfoot.md) maps the
commands, flags and modules.
