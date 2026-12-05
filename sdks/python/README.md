# spiderfootplus-client (Python)

A typed Python client for the [Spiderfootplus](https://spiderfootplus.com) REST
API, the one `spiderfootplus serve` exposes. Standard library only; Python 3.9+.

```sh
pip install ./sdks/python        # from a checkout of the repository
```

```python
from spiderfootplus_client import Client

sfp = Client()   # SPIDERFOOTPLUS_URL (default http://127.0.0.1:5001), SPIDERFOOTPLUS_API_TOKEN

scan = sfp.start_scan("example.com", use_case="passive")
for event in sfp.stream(scan["id"]):          # live, until the scan ends
    print(event["event_type"], event["data"])

done = sfp.wait(scan["id"])
print(done["status"], sfp.grade(scan["id"])["grade"])
for finding in sfp.correlations(scan["id"]):
    print(finding["risk"], finding["title"])
```

Start the server with `spiderfootplus serve`; it prints the API token. Use
only against assets you own or are authorised in writing to test.

## Methods

| Area | Methods |
| --- | --- |
| Server | `version`, `openapi`, `server`, `modules`, `event_types`, `rules` |
| Scans | `classify`, `scans`, `start_scan`, `scan`, `delete_scan`, `stop`, `pause`, `resume`, `wait` |
| Results | `events`, `iter_events`, `stream`, `summary`, `correlations`, `grade`, `diff`, `export`, `logs` |
| API keys | `keys`, `set_key`, `delete_key` (keys are never returned) |
| Monitors | `monitors`, `create_monitor`, `monitor`, `update_monitor`, `delete_monitor`, `run_monitor`, `monitor_runs`, `test_monitor` |
| Tokens | `tokens`, `create_token`, `delete_token` (with the server's own token) |
| Other | `health`, `check_health`, `cloud`, `push` |

Errors raise `ApiError` with `.status` and the server's `.message`. Responses
are plain dicts, typed with `TypedDict`s from `spiderfootplus_client.types`.
