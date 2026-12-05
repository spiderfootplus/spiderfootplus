# Scan profiles and watching a target

## Profiles

A profile is a named set of modules plus option overrides.

```sh
spiderfootplus profiles                 # list them
spiderfootplus profiles show web        # modules and options in one profile
spiderfootplus scan example.com -p quick
```

| Profile    | What it runs |
|------------|--------------|
| `quick`    | The main site only: DNS, mail records, web server, headers, TLS and technology. Well under a minute. |
| `standard` | The default when no profile is given: maps the external surface, including subdomains, common ports and exposure checks. |
| `web`      | Web applications: subdomains from certificates, then every site's headers, TLS, technology, well-known files, exposure checks and archived URLs. |
| `passive`  | Sends nothing to the target's own servers: certificate logs, public DNS, registration data, web archives and the data sources you have keys for. |
| `full`     | Every module and all 65,535 TCP ports. Slow and noisy; use only where you are authorised to test. |

Change one option for a single scan with `--set module.option=value`
(repeatable):

```sh
spiderfootplus scan example.com -p standard --set port_scan.ports=80,443,8080
```

Save your own profile, starting from a built-in one if you like:

```sh
spiderfootplus profiles save edge --from quick -m dns_resolve,http_probe,tech_detect,port_scan \
  --set port_scan.ports=80,443,8080 --about "web ports and stack"
spiderfootplus scan example.com -p edge
spiderfootplus profiles rm edge
```

Saved profiles live in `profiles.yaml` in the configuration folder that
`spiderfootplus profiles` prints (set `SPIDERFOOTPLUS_PROFILES` to use another file).
Unknown modules or options are rejected before the scan starts, with the
valid names listed.

## Watch

`spiderfootplus watch` scans a target again and prints only what changed since its
previous scan: hostnames, addresses, open ports, software, unsupported
versions, URLs, email addresses, and new or resolved findings. It compares
with the newest earlier scan that ran the same modules.

Keep it running in a terminal:

```sh
spiderfootplus watch example.com -p web --every 6h
```

Intervals: `30m`, `6h`, `1d`, `1h30m` (shortest `1m`, default `1d`). Ctrl+C
stops it.

Or let the operating system schedule it with `--once`, which runs one scan
and exits with code `0` when nothing changed and `3` when something did:

```sh
# cron, every day at 06:00
0 6 * * * cd /srv/recon && spiderfootplus watch example.com -p web --once
```

```powershell
# Windows Task Scheduler: action "spiderfootplus.exe", arguments:
watch example.com -p web --once --webhook https://hooks.example.com/abc
```

### Alerts

`--webhook URL` sends the changes when a run differs from the last one:

- a **Slack** incoming-webhook URL (`hooks.slack.com`) gets a Slack message;
- a **Discord** webhook URL (`discord.com/api/webhooks/…`) gets an embed,
  coloured by the worst new finding;
- any other URL gets JSON: `text` (and `content`) hold a readable message,
  and `summary`, `changes`, `findings_new`, `findings_resolved`, `scan_id`
  and `previous_scan_id` carry the details.

`--alert-on` decides which changes are worth a message:

| `--alert-on` | sends when |
| --- | --- |
| `any` (default) | anything changed: assets added or gone, findings new or resolved |
| `findings` | there is a new finding of any severity |
| `low`, `medium`, `high`, `critical` | there is a new finding of that severity or worse |

`--webhook-secret SECRET` (or `SPIDERFOOTPLUS_WEBHOOK_SECRET`) signs each
body with HMAC-SHA256 and sends it as `X-Spiderfootplus-Signature:
sha256=<hex>`, so the receiver can check the alert came from you:

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(SECRET, request_body, hashlib.sha256).hexdigest()
ok = hmac.compare_digest(expected, request.headers["X-Spiderfootplus-Signature"])
```

```sh
spiderfootplus watch example.com --every 6h   --webhook https://hooks.slack.com/services/T000/B000/XXXX --alert-on high
```

## Monitors in the web UI

`spiderfootplus serve` can do the watching itself. Open **Monitoring** in the
web UI, enter a target, a schedule (hourly to weekly) and, if you like, a
webhook with an alert policy and signing secret. The server runs each monitor
when it is due, compares the scan with the previous one, shows what changed,
and sends the same alerts as `watch`. Monitors survive restarts (they live in
the database); a missed run happens as soon as the server is back.

The same is available over the API: `GET/POST /api/monitors`,
`GET/PATCH/DELETE /api/monitors/{id}` and `POST /api/monitors/{id}/run`.
The webhook secret is write-only: the API says whether one is set, never
what it is.
